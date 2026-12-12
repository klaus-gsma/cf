package app

import (
	"slices"
	"testing"
)

func TestSearchHelpByTask(t *testing.T) {
	for query, first := range map[string]string{
		"delete A":                     "dns delete",
		"find A records":               "dns get",
		"add a":                        "dns add",
		"set IPv4":                     "dns set",
		"remove AAAA":                  "dns delete",
		"delete CNAME":                 "dns delete",
		"delete a gateway":             "aig delete",
		"add txt":                      "dns add",
		"find MX records":              "dns get",
		"show mx":                      "mail mx",
		"mail check":                   "mail check",
		"tls status":                   "tls status",
		"tls certificates":             "tls certificates",
		"domain health":                "doctor",
		"dkim selector":                "mail dkim",
		"clear cache":                  "cache purge",
		"switch account":               "use",
		"who am I":                     "profile get",
		"bulk upload dns":              "dns import",
		"copy-permissions":             "user copy-permissions",
		"top-up credits":               "aig topup",
		"dns get mx":                   "dns get",
		"edit DNS comment":             "dns update",
		"forgot requested by":          "dns update",
		"remove DNS tags":              "dns update",
		"open dashboard":               "open",
		"set account":                  "use",
		"mail server priority":         "mail mx",
		"delete mx by priority":        "dns delete",
		"mail setup google workspace":  "mail setup",
		"create a DNS record":          "dns add",
		"How do I remove an SPF term?": "dns spf remove",
		"spf":                          "dns spf",
		"top up credits":               "aig topup",
		"billing topup":                "aig billing topup",
		"purge cache":                  "cache purge",
		"wordpress":                    "cache wordpress",
		"wp preview":                   "cache wordpress plan",
		"rotate token":                 "token rotate",
		"lists item rm":                "list items delete",
		"dns":                          "dns",
		"picker":                       "dns delete",
		"delete MX --priority=0":       "dns delete",
		"--content-type":               "r2 put",
	} {
		got := searchHelp(query)
		if len(got) == 0 || got[0] != first || len(got) > 8 {
			t.Errorf("searchHelp(%q) = %q, want %q first", query, got, first)
		}
	}
}

func TestSearchHelpPrecision(t *testing.T) {
	for query, want := range map[string][]string{
		"  ": nil, "xyzzy": nil, "dns nonexistent": nil, "--content-typo": nil,
		"delete mx":                 {"dns delete"},
		"copy permissions":          {"user copy-permissions"},
		"--content":                 {"dns copy", "dns delete", "dns list", "dns proxy", "dns search", "dns update"},
		"--priority=0":              {"dns copy", "dns delete", "dns update", "mail setup"},
		"MX --priority=0":           {"mail setup", "dns delete", "dns copy", "dns update"},
		"dns update --requested-by": {"dns update"},
		"-F":                        {"api"},
		"--payment-method":          {"aig topup"},
		"billing --payment-method":  {"aig billing topup"},
	} {
		if got := searchHelp(query); !slices.Equal(got, want) {
			t.Errorf("searchHelp(%q) = %q, want %q", query, got, want)
		}
	}
}

func TestSuggestHelp(t *testing.T) {
	for _, test := range []struct{ parent, word, want string }{
		{"", "dsn", "dns"},
		{"dns", "delte", "dns delete"},
		{"dns", "remvoe", "dns delete"},
		{"cache", "workpress", "cache wordpress"},
		{"cache", "rulles", "cache rules"},
		{"aig", "billng", "aig billing"},
		{"dns", "ret", ""}, // ambiguous between set and get
		{"dns", "unknown", ""},
		{"dns", "xx", ""},
		{"dns", "--get", ""},
		{"zone", "<zone>", ""},
		{"kv", "billng", ""},
	} {
		if got := suggestHelp(test.parent, test.word); got != test.want {
			t.Errorf("suggestHelp(%q, %q) = %q, want %q", test.parent, test.word, got, test.want)
		}
	}
}
