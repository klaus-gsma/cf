package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSettingsScanPacing(t *testing.T) {
	// Model the clock so this also tests request spacing without real delays.
	start := time.Unix(100, 0)
	now := start
	calls := 0
	app, _ := newCompletionTestApp(nil, transportFunc(func(_ context.Context, r request) (response, error) {
		calls++
		now = now.Add(50 * time.Millisecond)
		return settingsApplyCountsResponse(map[string]any{"id": "ssl", "value": "strict"}, nil), nil
	}))
	app.now = func() time.Time { return now }
	app.client.sleep = func(d time.Duration) { now = now.Add(d) }
	zones := make([]settingsZoneWithAccount, settingsReadBudget+1)
	for i := range zones {
		zones[i].Zone.ID = fmt.Sprintf("%032x", i+1)
	}
	scan := settingsScan{app: app}
	if _, err := scan.read(zones, []string{"ssl"}); err != nil {
		t.Fatal(err)
	}
	if calls != len(zones) || now.Sub(start) != 5*time.Minute+50*time.Millisecond {
		t.Fatalf("read %d settings over %v", calls, now.Sub(start))
	}
}

func TestSettingsScanQuotasAndRetries(t *testing.T) {
	for _, tc := range []struct {
		name, rate, retry string
		throttled         int
		waits             []time.Duration
		stopped           bool
	}{
		{name: "spare capacity", rate: `"default";r=2;t=30`},
		{name: "tightest quota", rate: `"global";r=1;t=30, "burst";r=0;t=10`, waits: []time.Duration{15 * time.Second}},
		{name: "empty quota", rate: `"global";r=0;t=42`, waits: []time.Duration{42 * time.Second}},
		{name: "malformed quota", rate: `"global";r=no;t=42, "burst";r=0;t=bad`},
		{name: "recover", retry: "5", throttled: 1, waits: []time.Duration{5 * time.Second}},
		{name: "retry only once", retry: "300", throttled: 2, waits: []time.Duration{5 * time.Minute}, stopped: true},
		{name: "excessive wait", retry: "301", throttled: 1, stopped: true},
		{name: "malformed wait", retry: "later", throttled: 1, stopped: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads []string
			var waits []time.Duration
			now := time.Unix(100, 0)
			app, _ := newCompletionTestApp(nil, transportFunc(func(_ context.Context, r request) (response, error) {
				id := filepath.Base(r.URL)
				reads = append(reads, id)
				if len(reads) <= tc.throttled {
					return response{Status: http.StatusTooManyRequests, Headers: http.Header{"Retry-After": {tc.retry}}}, nil
				}
				result := settingsApplyCountsResponse(map[string]any{"id": id, "value": "on"}, nil)
				if len(reads) == 1 {
					result.Headers.Set("Ratelimit", tc.rate)
				}
				return result, nil
			}))
			app.now = func() time.Time { return now }
			app.client.sleep = func(d time.Duration) {
				waits = append(waits, d)
				now = now.Add(d)
			}
			scan := settingsScan{app: app}
			ids := []string{"ssl", "tls_1_3", "websockets"}
			got, err := scan.read([]settingsZoneWithAccount{{Zone: settingsZone{ID: settingsApplyCountsAlphaID}}}, ids)
			if err != nil || len(got) != 1 || (scan.stopped != nil) != tc.stopped || !slices.Equal(waits, tc.waits) {
				t.Fatalf("err=%v stopped=%v waits=%v reads=%v", err, scan.stopped, waits, reads)
			}
			want := slices.Repeat([]string{"ssl"}, tc.throttled)
			if !tc.stopped {
				want = append(want, ids...)
			}
			if !slices.Equal(reads, want) || tc.stopped && len(got[0].SettingErrors) != len(ids) || !tc.stopped && len(got[0].Settings) != len(ids) {
				t.Fatalf("reads=%v entry=%+v", reads, got[0])
			}
		})
	}
}

func TestSettingsScanCancellationDuringQuotaWait(t *testing.T) {
	calls := 0
	app, _ := newCompletionTestApp(nil, transportFunc(func(_ context.Context, r request) (response, error) {
		calls++
		return response{Status: http.StatusTooManyRequests, Headers: http.Header{"Retry-After": {"10"}}}, nil
	}))
	ctx, cancel := context.WithCancel(app.ctx)
	defer cancel()
	app.ctx = ctx
	app.client.sleep = func(time.Duration) { cancel() }
	scan := settingsScan{app: app}
	_, err := scan.read([]settingsZoneWithAccount{{Zone: settingsZone{ID: settingsApplyCountsAlphaID}}}, []string{"ssl"})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("err=%v requests=%d", err, calls)
	}
}

func TestSettingsExportCompleteness(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
	}{
		{"complete", 0},
		{"partial", 3},
		{"empty", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, output := newCompletionTestApp(nil, transportFunc(func(_ context.Context, r request) (response, error) {
				if strings.Contains(r.URL, "/zones?") {
					zones := []any{}
					if tc.name != "empty" {
						zones = append(zones, map[string]any{"id": settingsApplyCountsAlphaID, "name": "example.com", "status": "active", "account": map[string]any{"id": testAccountID}})
					}
					return settingsApplyCountsResponse(zones, nil), nil
				}
				id := filepath.Base(r.URL)
				if tc.name == "partial" && id == "ssl" {
					return response{Status: http.StatusForbidden}, nil
				}
				return settingsApplyCountsResponse(map[string]any{"id": id, "value": "on"}, nil), nil
			}))
			code := app.report(app.runSettingsExport([]string{"--account", testAccountID}))
			stderr := app.err.(*bytes.Buffer).String()
			if code != tc.code || strings.Contains(stderr, "Incomplete export") != (tc.code == 3) {
				t.Fatalf("exit=%d stderr=%q", code, stderr)
			}
			if _, err := decodeAny(output.Bytes()); err != nil || tc.name == "empty" && strings.TrimSpace(output.String()) != "[]" {
				t.Fatalf("invalid export: %s", output)
			}
		})
	}
}

func TestSettingsWizardIncompleteSourceRequiresConsent(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			app, _ := newCompletionTestApp(nil, transportFunc(func(_ context.Context, r request) (response, error) {
				if strings.Contains(r.URL, "/zones?") {
					return settingsApplyCountsResponse([]any{map[string]any{"id": settingsApplyCountsAlphaID, "name": "example.com", "status": "active", "account": map[string]any{"id": testAccountID}}}, nil), nil
				}
				id := filepath.Base(r.URL)
				if id == "ssl" {
					return response{Status: status}, nil
				}
				return settingsApplyCountsResponse(map[string]any{"id": id, "value": "on"}, nil), nil
			}))
			app.in = strings.NewReader("n\n")
			target := filepath.Join(t.TempDir(), "baseline.json")
			err := app.runSettingsBaselineCreate([]string{target, "--from-consensus", "--account", testAccountID, "--force"})
			prompt := app.err.(*bytes.Buffer).String()
			if err == nil || status == http.StatusForbidden && !strings.Contains(prompt, "Use this incomplete inventory") ||
				status == http.StatusTooManyRequests && !strings.Contains(err.Error(), "interrupted scan") {
				t.Fatalf("err=%v prompt=%q", err, prompt)
			}
			if _, err := os.Stat(target); !os.IsNotExist(err) {
				t.Fatalf("unexpected baseline: %v", err)
			}
		})
	}
}
