package app

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionRunsBeforeConfig(t *testing.T) {
	t.Setenv("CF_CONFIG_FILE", t.TempDir())
	if got := runOfflineHelp(t, "--version"); got != runOfflineHelp(t, "version") || !strings.HasPrefix(got, "cf  ") {
		t.Fatalf("version output %q", got)
	}
	details := runOfflineHelp(t, "version", "--verbose")
	if details != runOfflineHelp(t, "-v", "--version") || !strings.Contains(details, "Executable") ||
		!strings.Contains(details, "Build ID") || !strings.Contains(details, "Completions") {
		t.Fatal(details)
	}
	var info versionInfo
	raw := runOfflineHelp(t, "--version", "--json", "-v")
	if err := json.Unmarshal([]byte(raw), &info); err != nil || !filepath.IsAbs(info.Executable) ||
		len(info.Completions) != 64 || info.Go == "" || !strings.Contains(details, info.Completions) {
		t.Fatalf("%v %s", err, raw)
	}
}
