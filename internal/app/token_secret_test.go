package app

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTokenSecretFileReservesPrivateFileAndPreservesSavedSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	secret := "cfat_" + strings.Repeat("a", 40)
	sink, err := prepareTokenSecretFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Abort()
	assertFileContentAndMode(t, path, "", 0o600)
	if err := sink.Save(secret); err != nil {
		t.Fatal(err)
	}
	sink.Abort()
	assertFileContentAndMode(t, path, secret+"\n", 0o600)
	value, err := readTokenSecretFile(path)
	if err != nil || value != secret {
		t.Fatalf("saved token did not round trip: %v", err)
	}
	if err := sink.Save(strings.Repeat("b", 40)); err == nil {
		t.Fatal("saved file was available for reuse")
	}
	assertFileContentAndMode(t, path, secret+"\n", 0o600)
}

func TestTokenSecretFileDoesNotOverwriteExistingPaths(t *testing.T) {
	for _, kind := range []string{"file", "symlink", "directory", "missing parent"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "token")
			target := filepath.Join(dir, "existing")
			if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "file":
				path = target
			case "symlink":
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			case "missing parent":
				path = filepath.Join(dir, "missing", "token")
			}
			if sink, err := prepareTokenSecretFile(path); err == nil {
				sink.Abort()
				t.Fatal("reserved an existing or invalid destination")
			}
			assertFileContentAndMode(t, target, "keep", 0o600)
		})
	}
}

func TestTokenSecretFileAbortOnlyRemovesItsOwnReservation(t *testing.T) {
	t.Run("unused", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "token")
		sink, err := prepareTokenSecretFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sink.Abort()
		sink.Abort()
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("unused reservation remains: %v", err)
		}
	})
	t.Run("replaced", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "token")
		sink, err := prepareTokenSecretFile(path)
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Abort()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := sink.Save(strings.Repeat("x", 40)); err == nil {
			t.Fatal("saved a token after destination replacement")
		}
		sink.Abort()
		assertFileContentAndMode(t, path, "replacement", 0o600)
	})
	t.Run("written by another process", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "token")
		sink, err := prepareTokenSecretFile(path)
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Abort()
		if err := os.WriteFile(path, []byte("keep concurrent content"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := sink.Save(strings.Repeat("x", 40)); err == nil {
			t.Fatal("overwrote concurrent content")
		}
		sink.Abort()
		assertFileContentAndMode(t, path, "keep concurrent content", 0o600)
	})
}

func TestTokenSecretFileRejectsInvalidSecretWithoutLeakingIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	sink, err := prepareTokenSecretFile(path)
	if err != nil {
		t.Fatal(err)
	}
	secret := "private-invalid-token"
	err = sink.Save(secret)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("invalid token must fail without echoing its value: %v", err)
	}
	sink.Abort()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("invalid secret left an empty destination: %v", err)
	}
}

func TestReadTokenSecretFileAcceptsOnlyOneBoundedPrivateToken(t *testing.T) {
	secret := strings.Repeat("x", 40)
	for _, tc := range []struct {
		name, content string
		valid         bool
	}{
		{"raw", secret, true},
		{"newline", secret + "\n", true},
		{"windows newline", secret + "\r\n", true},
		{"max length", strings.Repeat("x", 80) + "\r\n", true},
		{"leading space", " " + secret, false},
		{"trailing space", secret + " ", false},
		{"multiple newlines", secret + "\n\n", false},
		{"bare carriage return", secret + "\r", false},
		{"multiple tokens", secret + "\n" + secret, false},
		{"empty", "", false},
		{"short", strings.Repeat("x", 39), false},
		{"long", strings.Repeat("x", 81), false},
		{"oversized", strings.Repeat("x", 4096), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			value, err := readTokenSecretFile(path)
			if tc.valid {
				if err != nil || len(value) < 40 || strings.ContainsAny(value, "\r\n") {
					t.Fatalf("valid token file rejected: %v", err)
				}
			} else if err == nil || value != "" || strings.Contains(err.Error(), secret) {
				t.Fatalf("invalid token file did not fail privately: %v", err)
			}
		})
	}
}

func TestReadTokenSecretFileRejectsSymlinksAndPublicFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "private")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 40)), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{link, dir} {
		if _, err := readTokenSecretFile(invalid); err == nil {
			t.Fatal("non-regular token file accepted")
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := readTokenSecretFile(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("group-readable token was accepted or unhelpful error: %v", err)
	}
}
