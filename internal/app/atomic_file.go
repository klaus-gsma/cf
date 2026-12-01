package app

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// writeAtomicFile installs a regular file without ever exposing a partial
// destination. New and replacement files use defaultMode so an older,
// over-permissive destination is repaired. Symlinks and non-regular
// destinations are refused.
func writeAtomicFile(path string, defaultMode fs.FileMode, write func(io.Writer) error) error {
	mode := defaultMode.Perm()
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to replace symlink: %s", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("destination is not a regular file: %s", path)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect destination %s: %w", path, err)
	}

	directory := filepath.Dir(path)
	info, err := os.Stat(directory)
	if err != nil {
		return fmt.Errorf("inspect destination directory %s: %w", directory, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("destination directory is not a directory: %s", directory)
	}

	temporary, err := os.CreateTemp(directory, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	installed := false
	defer func() {
		_ = temporary.Close()
		if !installed {
			_ = os.Remove(temporaryPath)
		}
	}()

	if err := temporary.Chmod(0o600); err != nil {
		return err
	}
	if err := write(temporary); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Chmod(mode); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	installed = true
	return nil
}

func writeAtomicReader(path string, defaultMode fs.FileMode, reader io.Reader) error {
	return writeAtomicFile(path, defaultMode, func(writer io.Writer) error {
		_, err := io.Copy(writer, reader)
		return err
	})
}
