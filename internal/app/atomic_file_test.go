package app

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteAtomicReaderForcesPrivateModeOnReplacement(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "artifact")
	if err := writeAtomicReader(path, 0o600, strings.NewReader("first")); err != nil {
		t.Fatalf("write new atomic file: %v", err)
	}
	assertFileContentAndMode(t, path, "first", 0o600)

	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatalf("chmod existing file: %v", err)
	}
	if err := writeAtomicReader(path, 0o600, strings.NewReader("replacement")); err != nil {
		t.Fatalf("replace atomic file: %v", err)
	}
	assertFileContentAndMode(t, path, "replacement", 0o600)
}

func TestWriteAtomicFileFailureDoesNotReplaceDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "artifact")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatalf("write original: %v", err)
	}
	err := writeAtomicFile(path, 0o600, func(writer io.Writer) error {
		_, _ = io.WriteString(writer, "partial")
		return errors.New("injected failure")
	})
	if err == nil {
		t.Fatal("atomic writer accepted an injected failure")
	}
	assertFileContentAndMode(t, path, "original", 0o600)
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".artifact.tmp-*"))
	if err != nil || len(matches) != 0 {
		t.Fatalf("temporary files after failure = %#v, err=%v", matches, err)
	}
}

func TestWriteAtomicReaderRefusesSymlinkDestination(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is not reliably available")
	}
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	link := filepath.Join(directory, "link")
	if err := os.WriteFile(target, []byte("target"), 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if err := writeAtomicReader(link, 0o600, strings.NewReader("replacement")); err == nil {
		t.Fatal("atomic writer replaced a symlink")
	}
	assertFileContentAndMode(t, target, "target", 0o600)
}

func TestSettingsBaselineForcesPrivateModeOnReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	baseline := map[string]any{"schema_version": 1, "rules": []any{}}
	if err := settingsWriteBaseline(path, baseline); err != nil {
		t.Fatalf("write new settings baseline: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat new baseline: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("new baseline mode = %#o, want 0600", got)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatalf("chmod baseline: %v", err)
	}
	if err := settingsWriteBaseline(path, baseline); err != nil {
		t.Fatalf("replace settings baseline: %v", err)
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatalf("stat replaced baseline: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("replaced baseline mode = %#o, want 0600", got)
	}
}

func assertFileContentAndMode(t *testing.T, path, want string, mode os.FileMode) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if string(data) != want || info.Mode().Perm() != mode {
		t.Fatalf("file = %q mode %#o, want %q mode %#o", data, info.Mode().Perm(), want, mode)
	}
}
