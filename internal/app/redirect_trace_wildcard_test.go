package app

import (
	"strings"
	"testing"
)

func TestTraceWildcard(t *testing.T) {
	// Examples from Cloudflare's Rules language wildcard operators.
	re, err := traceWildcard("http*://example.com/a/*", false)
	if err != nil {
		t.Fatal(err)
	}
	for input, want := range map[string]bool{
		"http://example.com/a/":                        true,
		"https://example.com/a/sub/folder/?name=value": true,
		"https://example.com/A/Some/Path":              true,
		"https://sub.example.com/a/":                   false,
		"https://exampleXcom/a/":                       false,
		"https://example.com/ab/":                      false,
		"prefix-http://example.com/a/":                 false,
	} {
		if re.MatchString(input) != want {
			t.Errorf("match %q, want %v", input, want)
		}
	}
	for _, invalid := range []string{`/**`, `/abc\`, `/a\b`} {
		if _, err := traceWildcard(invalid, false); err == nil {
			t.Errorf("accepted invalid wildcard %q", invalid)
		}
	}
}

func TestTraceWildcardReplace(t *testing.T) {
	for _, tc := range []struct {
		source, pattern, target, want string
		strict                        bool
	}{
		{"https://apps.example.com/calendar/admin?expand=true", "https://*.example.com/*/*", "https://example.com/${1}/${2}/${3}", "https://example.com/apps/calendar/admin?expand=true", false},
		{"https://example.com/applications/app1", "/applications/*", "/apps/${1}", "https://example.com/applications/app1", false},
		{"/calendar", "/*", "/apps/${1}", "/apps/calendar", false},
		{"/Apps/Calendar", "/apps/*", "/${1}", "/Calendar", false},
		{"/Apps/Calendar", "/apps/*", "/${1}", "/Apps/Calendar", true},
		{"/apps/calendar/login", "/apps/*/login", "/${1}/login", "/calendar/login", false},
		{"/a/b/c/", "/*/*", "/${2}/${1}", "/b/c//a", false},
		{`/a*b\c/$`, `/a\*b\\c/*`, `$$${1}-$${1}`, `$$-${1}`, false},
		{"/a/?x=1", "/a/*?x=1", "/b/${1}", "/b/", true},
		{"/1/2/3/4/5/6/7/8", "/*/*/*/*/*/*/*/*", "/${8}${1}", "/81", false},
	} {
		got, err := traceWildcardReplace(tc.source, tc.pattern, tc.target, tc.strict)
		if err != nil || got != tc.want {
			t.Errorf("replace %+v: got %q, %v", tc, got, err)
		}
	}
}

func TestTraceWildcardReplaceLimits(t *testing.T) {
	for _, invalid := range []string{"$", "$1", "${0}", "${2}", "${9}", "${10}", "${1", strings.Repeat("${1}", 9)} {
		if _, err := traceWildcardReplace("/a", "/*", invalid, false); err == nil {
			t.Errorf("accepted invalid substitution %q", invalid)
		}
	}
	source := strings.Repeat("a", maxTraceURLBytes/2)
	if got, err := traceWildcardReplace(source, "*", "${1}${1}", false); err != nil || len(got) != maxTraceURLBytes {
		t.Errorf("at limit: got %d bytes, %v", len(got), err)
	}
	if _, err := traceWildcardReplace(source, "*", "/${1}${1}", false); err == nil {
		t.Fatal("accepted oversized substitution")
	}
}
