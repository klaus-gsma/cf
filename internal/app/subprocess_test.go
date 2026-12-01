package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSanitizedChildEnvironmentRemovesCredentialFamilies(t *testing.T) {
	sensitive := []string{
		"CF_API_TOKEN", "CLOUDFLARE_API_TOKEN", "CF_API_KEY", "CLOUDFLARE_API_KEY",
		"CF_API_EMAIL", "CLOUDFLARE_EMAIL", "CF_CONFIG_FILE",
		"CF_R2_ACCESS_KEY_ID", "CF_R2_ACCOUNT_ID", "R2_SECRET_ACCESS_KEY",
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
		"AWS_PROFILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_WEB_IDENTITY_TOKEN_FILE",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN",
	}
	for _, name := range sensitive {
		t.Setenv(name, "must-not-reach-child")
	}
	t.Setenv("CF_TEST_MOCK", "preserved-test-control")
	t.Setenv("CF_CHILD_SAFE_VALUE", "preserved")

	got := make(map[string]string)
	for _, entry := range sanitizedChildEnvironment() {
		name, value, ok := strings.Cut(entry, "=")
		if ok {
			got[name] = value
		}
	}
	for _, name := range sensitive {
		if _, exists := got[name]; exists {
			t.Errorf("sensitive environment variable %s reached the child environment", name)
		}
	}
	if got["CF_CHILD_SAFE_VALUE"] != "preserved" || got["CF_TEST_MOCK"] != "preserved-test-control" {
		t.Fatalf("ordinary/test-control environment was not preserved: %#v", got)
	}

	command := sanitizedCommandContext(context.Background(), "does-not-run")
	if command.Env == nil {
		t.Fatal("sanitized command inherited the ambient environment")
	}
}

func TestRunJQDoesNotExposeExportedCredentials(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("focused fake jq uses a POSIX shell")
	}
	directory := t.TempDir()
	jq := filepath.Join(directory, "jq")
	script := "#!/bin/sh\n" +
		"if env | grep -E '^(CF_API_TOKEN|CLOUDFLARE_API_KEY|AWS_SECRET_ACCESS_KEY)=' >/dev/null; then exit 99; fi\n" +
		"cat\n"
	if err := os.WriteFile(jq, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake jq: %v", err)
	}
	t.Setenv("PATH", directory+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CF_API_TOKEN", "exported-token")
	t.Setenv("CLOUDFLARE_API_KEY", "exported-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "exported-r2-secret")

	output, errors := &bytes.Buffer{}, &bytes.Buffer{}
	application := &App{out: output, err: errors}
	if err := application.runJQ(".", []byte("payload\n")); err != nil {
		t.Fatalf("fake jq rejected its sanitized environment: %v, stderr=%q", err, errors.String())
	}
	if output.String() != "payload\n" {
		t.Fatalf("fake jq output = %q", output.String())
	}
}
