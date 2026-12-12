package app

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func wpTestHosts(prefix string, count int) []string {
	hosts := make([]string, count)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("%s%02d.a.b", prefix, i)
	}
	return hosts
}

func TestWordPressPurgeAfterChangingHosts(t *testing.T) {
	// The last host in the union is removed from the final policy. A retry
	// that simply rediscovers the current policy would miss this host.
	oldHosts, newHosts := wpTestHosts("z", 50), wpTestHosts("a", 51)
	all := slices.Concat(newHosts, oldHosts)
	for _, failAt := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("failure at batch %d", failAt), func(t *testing.T) {
			a, out, stderr, api := newZoneRateTestApp(t)
			api.zone = zoneRateTestZone(zoneRateTestZoneID, "a.b", testAccountID)
			existing, err := buildWordPressPolicy(oldHosts, wordpressOptions{edgeTTL: 900, staleWhileRevalidate: 30, staleIfError: 86400})
			if err != nil {
				t.Fatal(err)
			}
			rulesets := make(map[string]map[string]any)
			for phase, roles := range map[string][]string{wpRequestPhase: {"candidate", "bypass"}, wpResponsePhase: {"safe_response", "unsafe_response"}} {
				var rules []any
				for _, role := range roles {
					rule := wpDesiredRule(existing, role)
					rule["id"] = role
					rules = append(rules, rule)
				}
				rulesets[phase] = map[string]any{"id": phase, "rules": rules}
			}
			var batches [][]string
			api.hook = func(r request) (response, error, bool) {
				for phase, set := range rulesets {
					if r.Method == http.MethodGet && strings.HasSuffix(r.URL, "/rulesets/phases/"+phase+"/entrypoint") {
						return zoneRateTestEnvelope(set), nil, true
					}
					for i, raw := range wpRules(set) {
						id := raw.(map[string]any)["id"].(string)
						if r.Method == http.MethodPatch && strings.HasSuffix(r.URL, "/rulesets/"+phase+"/rules/"+id) {
							var rule map[string]any
							if err := decodeJSON(r.Body, &rule); err != nil {
								t.Fatal(err)
							}
							rule["id"] = id
							wpRules(set)[i] = rule
							return zoneRateTestEnvelope(set), nil, true
						}
					}
				}
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL, "/zones/"+zoneRateTestZoneID+"/purge_cache") {
					if !slices.Equal(wpHostsFromRole(rulesets[wpRequestPhase], "candidate"), newHosts) || !slices.Equal(wpHostsFromRole(rulesets[wpResponsePhase], "safe_response"), newHosts) {
						t.Fatal("purge before finalizing both phases")
					}
					var body struct{ Hosts []string }
					if err := decodeJSON(r.Body, &body); err != nil {
						t.Fatal(err)
					}
					batches = append(batches, body.Hosts)
					if len(batches) == failAt {
						return zoneRateTestFailure(http.StatusServiceUnavailable), nil, true
					}
					return zoneRateTestEnvelope(map[string]any{"id": zoneRateTestZoneID}), nil, true
				}
				return response{}, nil, false
			}
			err = a.runWordPress(append([]string{"apply", "--zone", zoneRateTestZoneID, "--purge", "--json"}, newHosts...))
			if (err != nil) != (failAt != 0) {
				t.Fatalf("apply: %v, stderr %s", err, stderr)
			}
			var report struct {
				Applied, Purged bool
				Hosts           []string
				PurgedHosts     []string `json:"purged_hosts"`
				Unconfirmed     []string `json:"unconfirmed_hosts"`
			}
			if err := decodeJSON(out.Bytes(), &report); err != nil {
				t.Fatalf("report %v: %s", err, out)
			}
			if !report.Applied || report.Purged != (failAt == 0) || !slices.Equal(report.Hosts, newHosts) {
				t.Fatalf("incorrect report %+v", report)
			}
			accepted := len(all)
			if failAt > 0 {
				accepted = (failAt - 1) * 100
				retry := "cf cache wordpress purge --zone " + zoneRateTestZoneID + " " + strings.Join(all[accepted:], " ") + "\n"
				if !strings.Contains(stderr.String(), retry) || !strings.Contains(stderr.String(), "rules were applied") {
					t.Fatalf("missing recovery instructions: %s", stderr)
				}
			}
			if !slices.Equal(report.PurgedHosts, all[:accepted]) || !slices.Equal(report.Unconfirmed, all[accepted:]) {
				t.Fatalf("incorrect progress %+v", report)
			}
			if len(batches) != map[int]int{0: 2, 1: 1, 2: 2}[failAt] || !slices.Equal(batches[0], all[:100]) || len(batches) > 1 && !slices.Equal(batches[1], all[100:]) {
				t.Fatalf("wrong batches: %v", batches)
			}
		})
	}
}

func TestWordPressPurgeCanRetryEntireUnion(t *testing.T) {
	a, _, _, api := newZoneRateTestApp(t)
	api.zone = zoneRateTestZone(zoneRateTestZoneID, "a.b", testAccountID)
	hosts := slices.Concat(wpTestHosts("a", 100), wpTestHosts("b", 100))
	args := append([]string{"--zone", zoneRateTestZoneID, "B00.A.B."}, hosts...)
	if err := a.runWordPressPlanOrApply("apply", args); err == nil || len(api.requests) > 0 {
		t.Fatal("oversized final policy reached the API")
	}
	if err := a.runWordPressPurge(append(slices.Clone(args), "--dry-run")); err != nil || len(api.writes()) > 0 {
		t.Fatalf("preview: %v", err)
	}
	var got []string
	api.hook = func(r request) (response, error, bool) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL, "/purge_cache") {
			var body struct{ Hosts []string }
			if err := decodeJSON(r.Body, &body); err != nil || len(body.Hosts) != 100 {
				t.Fatalf("wrong batch: %s", r.Body)
			}
			got = append(got, body.Hosts...)
			return zoneRateTestEnvelope(map[string]any{"id": zoneRateTestZoneID}), nil, true
		}
		return response{}, nil, false
	}
	if err := a.runWordPressPurge(args); err != nil || !slices.Equal(got, hosts) || len(api.writes()) != 2 {
		t.Fatalf("retry: %v, hosts %v", err, got)
	}
}

func TestWordPressPurgeRejectsOutOfZoneManagedHost(t *testing.T) {
	a, _, _, api := newZoneRateTestApp(t)
	api.zone = zoneRateTestZone(zoneRateTestZoneID, "example.org", testAccountID)
	api.hook = func(r request) (response, error, bool) {
		if strings.HasSuffix(r.URL, "/entrypoint") {
			return zoneRateTestEnvelope(map[string]any{"rules": []any{map[string]any{"ref": wpCanonicalRefs["candidate"], "expression": `http.host eq "unrelated.example.com"`}}}), nil, true
		}
		return response{}, nil, false
	}
	if err := a.runWordPressPurge([]string{"--zone", zoneRateTestZoneID}); err == nil || !strings.Contains(err.Error(), "outside zone") || len(api.writes()) != 0 {
		t.Fatalf("purge: %v", err)
	}
}
