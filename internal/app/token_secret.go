package app

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

const maxTokenSecretBytes = 80

// Reserve the destination before a token mutation. An existing secret must not
// be overwritten when a request fails or returns an unexpected response.
type tokenSecretFile struct {
	path     string
	file     *os.File
	identity os.FileInfo
	preserve bool
}

func prepareTokenSecretFile(path string) (*tokenSecretFile, error) {
	if strings.TrimSpace(path) == "" {
		return nil, failf("--secret-file requires a new file path.")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("reserve new token secret file: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("inspect token secret file: %w", err)
	}
	sink := &tokenSecretFile{path: path, file: file, identity: info}
	if !info.Mode().IsRegular() {
		sink.Abort()
		return nil, failf("Token secret destination must be a regular file.")
	}
	if err := file.Chmod(0o600); err != nil {
		sink.Abort()
		return nil, fmt.Errorf("secure token secret file: %w", err)
	}
	return sink, nil
}

func validTokenSecret(value string) bool {
	if len(value) < 40 || len(value) > maxTokenSecretBytes {
		return false
	}
	for _, character := range value {
		if character < '!' || character > '~' {
			return false
		}
	}
	return true
}

func (s *tokenSecretFile) sameDestination() bool {
	info, err := os.Lstat(s.path)
	return err == nil && info.Mode().IsRegular() && os.SameFile(s.identity, info)
}

func (s *tokenSecretFile) Save(value string) error {
	if !validTokenSecret(value) {
		return failf("Cloudflare returned an invalid token secret; inspect the token before retrying.")
	}
	if s.file == nil || s.preserve {
		return failf("The token secret destination is no longer available for writing.")
	}
	if !s.sameDestination() {
		return failf("The reserved token secret destination changed before the secret could be saved.")
	}
	info, err := s.file.Stat()
	if err != nil || info.Size() != 0 {
		return failf("The reserved token secret file changed before the secret could be saved.")
	}
	if err := s.file.Chmod(0o600); err != nil {
		return fmt.Errorf("secure token secret file: %w", err)
	}
	// Once writing begins, preserve even an incomplete file for recovery if a
	// disk or close error occurs. The caller reports the mutation as partial.
	s.preserve = true
	if _, err := io.WriteString(s.file, value+"\n"); err != nil {
		return fmt.Errorf("write token secret file (file retained for inspection): %w", err)
	}
	if err := s.file.Sync(); err != nil {
		return fmt.Errorf("sync token secret file (file retained for inspection): %w", err)
	}
	closeErr := s.file.Close()
	s.file = nil
	if closeErr != nil {
		return fmt.Errorf("close token secret file (file retained for inspection): %w", closeErr)
	}
	if !s.sameDestination() {
		return failf("The token secret destination changed while saving; inspect the token before retrying.")
	}
	return nil
}

func (s *tokenSecretFile) Abort() {
	if s == nil {
		return
	}
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	if !s.preserve {
		info, err := os.Lstat(s.path)
		if err == nil && info.Mode().IsRegular() && info.Size() == 0 && os.SameFile(s.identity, info) {
			_ = os.Remove(s.path)
		}
	}
}

// A token file contains one opaque token and, optionally, one terminal newline.
// Keep reads bounded and validate the opened file as well as its pathname.
func readTokenSecretFile(path string) (string, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("inspect token file: %w", err)
	}
	if !before.Mode().IsRegular() {
		return "", failf("--token-file must name a regular file, not a symlink or device.")
	}
	if runtime.GOOS != "windows" && before.Mode().Perm()&0o077 != 0 {
		return "", failf("Token file is accessible to other users; restrict it with chmod 600 before use.")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open token file: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return "", failf("Token file changed while opening it.")
	}
	current, err := os.Lstat(path)
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(opened, current) {
		return "", failf("Token file changed while opening it.")
	}
	if runtime.GOOS != "windows" && opened.Mode().Perm()&0o077 != 0 {
		return "", failf("Token file is accessible to other users; restrict it with chmod 600 before use.")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxTokenSecretBytes+3))
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	value := string(data)
	if strings.HasSuffix(value, "\r\n") {
		value = strings.TrimSuffix(value, "\r\n")
	} else {
		value = strings.TrimSuffix(value, "\n")
	}
	if !validTokenSecret(value) {
		return "", failf("Token file must contain one 40–80 character token with no whitespace, optionally followed by a newline.")
	}
	return value, nil
}
