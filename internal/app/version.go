package app

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
)

// scripts/build supplies these from the captured index, independently of the
// repository (if any) the caller happens to be running cf from.
var buildTree, buildRevision string

type versionInfo struct {
	BuildID     string `json:"build_id"`
	SourceTree  string `json:"source_tree"`
	Revision    string `json:"revision"`
	Executable  string `json:"executable"`
	Go          string `json:"go_version"`
	Platform    string `json:"platform"`
	Completions string `json:"completions_sha256"`
}

func currentVersion() (versionInfo, error) {
	exe, err := os.Executable()
	if err != nil {
		return versionInfo{}, err
	}
	if path, err := filepath.EvalSymlinks(exe); err == nil {
		exe = path
	}
	v := versionInfo{
		SourceTree: buildTree, Revision: buildRevision, Executable: exe,
		Go: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH,
	}
	if v.SourceTree != "" {
		v.BuildID = "cf-git-tree-" + v.SourceTree
	} else if info, ok := debug.ReadBuildInfo(); ok {
		// Direct go builds may include VCS metadata but lack a captured tree.
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				v.Revision = s.Value
			}
			if s.Key == "vcs.modified" && s.Value == "true" {
				v.Revision = ""
				break
			}
		}
	}
	sum := sha256.New()
	for _, name := range []string{"_cf", "cf.bash", "cf.fish", "cf-api.tsv"} {
		data, err := embeddedAssets.ReadFile("assets/completions/" + name)
		if err != nil {
			return versionInfo{}, err
		}
		fmt.Fprintf(sum, "%s %d\n", name, len(data))
		sum.Write(data)
	}
	v.Completions = fmt.Sprintf("%x", sum.Sum(nil))
	return v, nil
}

func (a *App) runVersion(args []string, verbose bool) error {
	json := len(args) == 1 && args[0] == "--json"
	if len(args) != 0 && !json {
		return failf("Usage: cf version [-v|--verbose] [--json]")
	}
	v, err := currentVersion()
	if err != nil {
		return err
	}
	if json {
		return writeJSON(a.out, v, isTerminal(a.out))
	}
	switch {
	case v.Revision != "":
		a.println("cf  %.12s", v.Revision)
	case v.SourceTree != "":
		a.println("cf  tree %.12s (staged)", v.SourceTree)
	default:
		a.println("cf  development build")
	}
	if verbose {
		a.println("  Executable    %s", safeProfileText(v.Executable))
		a.println("  Revision      %s", defaultString(v.Revision, "unavailable"))
		a.println("  Build ID      %s", defaultString(v.BuildID, "unavailable"))
		a.println("  Completions   sha256:%s", v.Completions)
		a.println("  Runtime       %s  %s", v.Go, v.Platform)
	}
	return nil
}
