package app

import (
	"regexp"
	"strings"
	"testing"
)

var redirectTestPredicate = regexp.MustCompile(`^\(*\s*(http\.request\.full_uri\s+eq\s+|starts_with\(http\.request\.full_uri,\s*)"([^"]*)"\s*\)*$`)

// Evaluate the two Rules language predicates emitted by redirect add, using
// the expression from the outgoing payload rather than the CLI's matcher.
func evaluateRedirectTestExpression(t *testing.T, expression, uri string) bool {
	t.Helper()
	matches := false
	for _, clause := range strings.Split(expression, " or ") {
		m := redirectTestPredicate.FindStringSubmatch(strings.TrimSpace(clause))
		if m == nil {
			t.Fatalf("unexpected redirect predicate %q in %s", clause, expression)
		}
		if strings.HasPrefix(m[1], "starts_with") {
			matches = matches || strings.HasPrefix(uri, m[2])
		} else {
			matches = matches || uri == m[2]
		}
	}
	return matches
}

func TestRedirectSourceMatchPreview(t *testing.T) {
	const origin = "https://www.example.com"
	for _, tc := range []struct {
		name, path            string
		flags, accept, reject []string
		preserve              bool
	}{
		{"prefix", "/coverage/", []string{"--prefix"},
			[]string{"/coverage", "/coverage/", "/coverage?x=1", "/coverage/map/deep?v=1"},
			[]string{"/", "/Coverage", "/coverage-maps", "/coverage%2Fmaps"}, false},
		{"slash with fixed query", "/coverage/?a=1&b=2", []string{"--ignore-trailing-slash"},
			[]string{"/coverage?a=1&b=2", "/coverage/?a=1&b=2"},
			[]string{"/coverage/", "/coverage", "/coverage/map?a=1&b=2", "/coverage/?b=2&a=1", "/coverage/?a=1&b=20"}, false},
		{"ignore query only", "/coverage/", []string{"--ignore-query"},
			[]string{"/coverage/", "/coverage/?src=x"}, []string{"/coverage", "/coverage?src=x", "/coverage/map"}, false},
		{"slash and query", "/coverage", []string{"--ignore-trailing-slash", "--ignore-query"},
			[]string{"/coverage", "/coverage?src=x", "/coverage/", "/coverage/?src=x"},
			[]string{"/coverage/map", "/coverage-maps?src=x", "/coverage%2F"}, false},
		{"root prefix", "/", []string{"--prefix"}, []string{"/", "/?a=b", "/map"}, nil, false},
		{"preserve with exact match", "/coverage/?a=1", []string{"--preserve-query-string"},
			[]string{"/coverage/?a=1"}, []string{"/coverage/", "/coverage/?a=2"}, true},
		{"preserve with any query", "/coverage/", []string{"--preserve-query-string", "--ignore-query"},
			[]string{"/coverage/", "/coverage/?a=2"}, []string{"/coverage/map?a=2"}, true},
		{"preserve with prefix", "/coverage/", []string{"--preserve-query-string", "--prefix"},
			[]string{"/coverage", "/coverage/map?a=2"}, []string{"/coverage-maps?a=2"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
			destination := origin + "/coverage-maps?edition=fixed#map"
			if tc.path == "/" { // A root prefix covers every path on the same origin.
				destination = redirectTestDestination
			}
			args := append([]string{"redirect", "add", origin + tc.path, destination, "308", "--dry-run", "--json"}, tc.flags...)
			if err := a.dispatch(args); err != nil {
				t.Fatal(err)
			}
			var report struct {
				Request struct {
					Body struct {
						Expression string
						Parameters struct {
							FromValue struct {
								Target   map[string]string `json:"target_url"`
								Preserve bool              `json:"preserve_query_string"`
							} `json:"from_value"`
						} `json:"action_parameters"`
					}
				}
			}
			if err := decodeJSON(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			body := report.Request.Body
			action := body.Parameters.FromValue
			if len(action.Target) != 1 || action.Target["value"] != destination || action.Preserve != tc.preserve || len(f.zoneAPI.writes()) != 0 {
				t.Fatalf("unexpected destination action or preview write: %s", out)
			}
			for _, path := range tc.accept {
				if !evaluateRedirectTestExpression(t, body.Expression, origin+path) {
					t.Errorf("expected %q to match %s", path, body.Expression)
				}
			}
			for _, path := range tc.reject {
				if evaluateRedirectTestExpression(t, body.Expression, origin+path) {
					t.Errorf("unexpected match for %q in %s", path, body.Expression)
				}
			}
			for _, other := range []string{"http://www.example.com", "https://www.example.com.example.org", "https://www.example.com:8443"} {
				if evaluateRedirectTestExpression(t, body.Expression, other+tc.accept[0]) {
					t.Errorf("redirect crossed origin to %s", other)
				}
			}
		})
	}
}

func TestRedirectSourceMatchIdentity(t *testing.T) {
	a, out, f := newRedirectFixture(t, zoneRateTestZoneID)
	add := func(source string, flags ...string) string {
		t.Helper()
		out.Reset()
		if err := a.dispatch(append([]string{"redirect", "add", source, redirectTestDestination, "308", "--json"}, flags...)); err != nil {
			t.Fatal(err)
		}
		rules := cacheRules(f.ruleset)
		return stringValue(cacheTestBodyMap(t, rules[len(rules)-1])["ref"])
	}
	exact := add(redirectTestSource)
	// Existing exact matches use the first 16 bytes of the source URL's SHA-256.
	if exact != "cf_redirect_cd6c9d47d52c7c85310373737bf1f018" {
		t.Fatalf("exact ref changed from the previously shipped value: %s", exact)
	}
	prefix := add(redirectTestSource, "--prefix")
	if exact == prefix || len(f.zoneAPI.writes()) != 2 {
		t.Fatal("distinct redirect matches must have independent rule references")
	}
	repeated := add(strings.TrimSuffix(redirectTestSource, "/"), "--ignore-query", "--ignore-trailing-slash", "--prefix")
	if repeated != prefix || len(f.zoneAPI.writes()) != 2 || !strings.Contains(out.String(), "unchanged") {
		t.Fatalf("equivalent prefix was not idempotent: %s", out)
	}
}

func TestRedirectSourceMatchErrorsAreLocal(t *testing.T) {
	const base = "https://www.example.com/coverage"
	for _, tc := range []struct {
		source, dest, flag string
	}{
		{base + "?a=b", redirectTestDestination, "--prefix"},
		{base + "?", redirectTestDestination, "--ignore-query"},
		{base, base + "/map?v=1#list", "--prefix"},
		{base, "https://www.example.com//coverage/child", "--prefix"},
		{base, base + "/%2e%2e/co%76erage/page", "--prefix"},
		{base + "/" + strings.Repeat("x", 1400), redirectTestDestination, "--prefix"},
		{base + "?x=1", base + "/?x=1", "--ignore-trailing-slash"},
		{base, base + "?ref=x", "--ignore-query"},
	} {
		a, _, f := newRedirectFixture(t, zoneRateTestZoneID)
		if err := a.dispatch([]string{"redirect", "add", tc.source, tc.dest, "308", tc.flag}); err == nil || len(f.zoneAPI.requests) != 0 {
			t.Errorf("expected local rejection for %v; err=%v, requests=%d", tc, err, len(f.zoneAPI.requests))
		}
	}
}
