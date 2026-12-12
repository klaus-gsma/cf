package app

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestCachePurgeTargets(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		body string
	}{
		{"targeted purge with saved zone", []string{"--tag", "media"}, `{"tags":["media"]}`},
		{"explicit zone ID", []string{"--zone", zoneRateTestZoneID, "--json"}, `{"purge_everything":true}`},
		{"zone name overrides default", []string{"ExAmPle.COM"}, `{"purge_everything":true}`},
		{"prefixes", []string{zoneRateTestZoneID, "--prefix", "example.com/static", "--prefix", "www.example.com/blog/"}, `{"prefixes":["example.com/static","www.example.com/blog/"]}`},
		{"tags", []string{"--zone", zoneRateTestZoneID, "--tag", "media", "--tag", "post-73"}, `{"tags":["media","post-73"]}`},
		{"hosts", []string{"--host", "cdn.example.com", "--host", "www.example.com", zoneRateTestZoneID}, `{"hosts":["cdn.example.com","www.example.com"]}`},
		{"URLs", []string{zoneRateTestZoneID, "--url", "https://example.com/blog/a%2Fb?v=2&lang=en", "--url", "http://www.example.com/"}, `{"files":["https://example.com/blog/a%2Fb?v=2&lang=en","http://www.example.com/"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, out, _, api := newZoneRateTestApp(t)
			wantID := zoneRateTestZoneID
			if tc.name == "targeted purge with saved zone" {
				a.env.values["CF_ZONE_ID"] = wantID
			}
			api.hook = func(r request) (response, error, bool) {
				if r.Method != http.MethodPost {
					return response{}, nil, false
				}
				if want := cloudflareAPIBase + "/zones/" + wantID + "/purge_cache"; r.URL != want {
					t.Fatalf("POST %s, want %s", r.URL, want)
				}
				got, err := decodeAny(r.Body)
				expected, parseErr := decodeAny([]byte(tc.body))
				if err != nil || parseErr != nil || !jsonEqual(got, expected) {
					t.Fatalf("purge body = %s, want %s", r.Body, tc.body)
				}
				return zoneRateTestEnvelope(map[string]any{"id": wantID}), nil, true
			}
			if err := a.dispatch(append([]string{"cache", "purge"}, tc.args...)); err != nil {
				t.Fatal(err)
			}
			if got := len(api.writes()); got != 1 {
				t.Fatalf("purge writes = %d, want one", got)
			}
			if tc.name == "explicit zone ID" {
				if len(api.requests) != 1 {
					t.Fatalf("purging by ID should require only Cache Purge permission, got %d requests", len(api.requests))
				}
				var report struct {
					Result struct{ ID string }
				}
				if err := decodeJSON(out.Bytes(), &report); err != nil || report.Result.ID != wantID {
					t.Fatalf("invalid JSON purge result: %s (error: %v)", out, err)
				}
			}
		})
	}
}

func TestCachePurgeVerifiesSavedZoneBeforeUse(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"tags", []string{"--tag", "media"}},
		{"hosts", []string{"--host", "www.example.com"}},
		{"URLs", []string{"--url", "https://example.com/"}},
		{"prefixes", []string{"--prefix", "example.com/assets"}},
		{"preview", []string{"--tag", "media", "--dry-run", "--json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, out, _, api := newZoneRateTestApp(t)
			a.env.values["CF_ZONE_ID"] = zoneRateTestZoneID
			a.env.values["CF_ACCOUNT_ID"] = zoneRateTestOtherAccount
			err := a.dispatch(append([]string{"cache", "purge"}, tc.args...))
			if err == nil || !strings.Contains(err.Error(), "CF_ZONE_ID") || out.Len() != 0 {
				t.Fatalf("stale saved zone: error=%v stdout=%s", err, out)
			}
			if len(api.requests) != 1 || api.requests[0].Method != http.MethodGet || api.requests[0].URL != cloudflareAPIBase+"/zones/"+zoneRateTestZoneID {
				t.Fatalf("expected only the saved zone lookup, got %v", api.requests)
			}
		})
	}
}

func TestCachePurgeExplicitIDSkipsSavedZoneCheck(t *testing.T) {
	for _, args := range [][]string{{zoneRateTestZoneID}, {"--zone", zoneRateTestZoneID}} {
		a, _, _, api := newZoneRateTestApp(t)
		a.env.values["CF_ZONE_ID"] = zoneRateTestZoneID
		a.env.values["CF_ACCOUNT_ID"] = zoneRateTestOtherAccount
		api.hook = func(r request) (response, error, bool) {
			if r.Method != http.MethodPost || r.URL != cloudflareAPIBase+"/zones/"+zoneRateTestZoneID+"/purge_cache" {
				t.Fatalf("unexpected request %s %s", r.Method, r.URL)
			}
			return zoneRateTestEnvelope(map[string]any{"id": zoneRateTestZoneID}), nil, true
		}
		if err := a.dispatch(append([]string{"cache", "purge", "--tag", "media"}, args...)); err != nil || len(api.requests) != 1 {
			t.Fatalf("explicit zone %v: error=%v requests=%d", args, err, len(api.requests))
		}
	}
}

func TestFullCachePurgeRequiresExplicitZone(t *testing.T) {
	for _, args := range [][]string{nil, {"--json"}} {
		a, out, _, api := newZoneRateTestApp(t)
		// Changing the default account leaves the previous CF_ZONE_ID in place.
		a.env.values["CF_ACCOUNT_ID"] = zoneRateTestOtherAccount
		err := a.dispatch(append([]string{"cache", "purge"}, args...))
		if err == nil || !strings.Contains(err.Error(), "explicit zone") || len(api.requests) != 0 || out.Len() != 0 {
			t.Fatalf("implicit purge %v: error=%v requests=%d stdout=%s", args, err, len(api.requests), out)
		}
	}
}

func TestCachePurgePreview(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"example.com", "--dry-run", "--json"}, `{"purge_everything":true}`},
		{[]string{"--dry-run", "--json"}, `{"purge_everything":true}`},
		{[]string{"--tag", "release", "-n", "--json"}, `{"tags":["release"]}`},
	} {
		a, out, _, api := newZoneRateTestApp(t)
		a.env.values["CF_ZONE_ID"] = zoneRateTestZoneID
		if err := a.dispatch(append([]string{"cache", "purge"}, tc.args...)); err != nil {
			t.Fatal(err)
		}
		var report map[string]any
		err := decodeJSON(out.Bytes(), &report)
		if err != nil || report["dry_run"] != true || jsonString(report["request"]) != tc.want || len(api.writes()) != 0 {
			t.Fatalf("preview %v: writes=%d stdout=%s error=%v", tc.args, len(api.writes()), out, err)
		}
	}
}

func TestCachePurgeRejectsInvalidTargetsWithoutWriting(t *testing.T) {
	for _, args := range [][]string{
		nil, {"--tag"}, {"--tag", ""}, {"--tag", "--json"}, {"--prefix", " "}, {"--prefxi", "example.com/blog"},
		{"--url", "/static/logo"}, {"--host", "https://example.com/path"}, {"--prefix", "example.com/path?item=1"},
		{"--tag", "one,two"}, {"--url", "https://example.com/image#part"},
		{"--prefix", "example.com" + strings.Repeat("/a", 32)},
		{"--tag", "release", "--prefix", "example.com/assets"}, {"--zone", zoneRateTestZoneID, zoneRateTestOtherZoneID},
		{zoneRateTestZoneID, zoneRateTestOtherZoneID},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			a, _, _, api := newZoneRateTestApp(t)
			if args == nil {
				delete(a.env.values, "CF_ZONE_ID")
			}
			if err := a.dispatch(append([]string{"cache", "purge"}, args...)); err == nil || len(api.writes()) != 0 {
				t.Fatalf("invalid purge %v: error=%v writes=%d", args, err, len(api.writes()))
			}
		})
	}
}

func TestCachePurgeLimits(t *testing.T) {
	for _, tc := range []struct {
		flag, pattern string
		limit         int
	}{
		{"--tag", "asset-%d", 100},
		{"--url", "https://example.com/asset-%d", 500},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			a, _, _, api := newZoneRateTestApp(t)
			args := []string{"cache", "purge", zoneRateTestZoneID, "--dry-run"}
			for i := 0; i < tc.limit; i++ {
				args = append(args, tc.flag, fmt.Sprintf(tc.pattern, i))
			}
			if err := a.dispatch(args); err != nil {
				t.Fatalf("preview at maximum target count: %v", err)
			}
			args = append(args, tc.flag, fmt.Sprintf(tc.pattern, tc.limit))
			if err := a.dispatch(args); err == nil || len(api.requests) != 0 {
				t.Fatalf("oversized purge: error=%v requests=%d", err, len(api.requests))
			}
		})
	}
}

func TestCachePurgeRejectsAmbiguousZone(t *testing.T) {
	a, _, _, api := newZoneRateTestApp(t)
	other := zoneRateTestZone(zoneRateTestOtherZoneID, "example.com", zoneRateTestOtherAccount)
	delete(a.env.values, "CF_ACCOUNT_ID")
	api.pages = [][]any{{api.zone}, {other}}
	if err := a.dispatch([]string{"cache", "purge", "example.com"}); err == nil || len(api.writes()) != 0 {
		t.Fatalf("ambiguous zone: error=%v writes=%d", err, len(api.writes()))
	}
}

func TestCachePurgePropagatesFailureWithoutRetry(t *testing.T) {
	a, _, _, api := newZoneRateTestApp(t)
	api.hook = func(r request) (response, error, bool) {
		if r.Method != http.MethodPost {
			return response{}, nil, false
		}
		return zoneRateTestFailure(http.StatusServiceUnavailable), nil, true
	}
	// The fixture sets CF_API_RETRIES=20; a cache purge has one submission.
	if err := a.dispatch([]string{"cache", "purge", zoneRateTestZoneID, "--tag", "release"}); err == nil || len(api.writes()) != 1 {
		t.Fatalf("failed purge: error=%v writes=%d", err, len(api.writes()))
	}
}
