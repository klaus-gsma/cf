package app

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	cacheTestZoneID    = "0123456789abcdef0123456789abcdef"
	cacheTestRulesetID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cacheTestAlphaID   = "11111111111111111111111111111111"
	cacheTestBetaID    = "22222222222222222222222222222222"
	cacheTestNewID     = "33333333333333333333333333333333"
)

type cacheTestRequest struct {
	method string
	url    string
	body   any
}

type cacheRulesTransport struct {
	t        *testing.T
	missing  bool
	ruleset  map[string]any
	requests []cacheTestRequest
}

func newCacheRulesTransport(t *testing.T, missing bool) *cacheRulesTransport {
	t.Helper()
	return &cacheRulesTransport{
		t:       t,
		missing: missing,
		ruleset: map[string]any{
			"id":    cacheTestRulesetID,
			"kind":  "zone",
			"phase": cacheRulesPhase,
			"rules": []any{
				map[string]any{
					"id": cacheTestAlphaID, "ref": "alpha", "description": "Alpha rule",
					"action": "set_cache_settings", "expression": `(http.host eq "alpha.example")`,
					"action_parameters": map[string]any{"cache": true}, "enabled": true,
				},
				map[string]any{
					"id": cacheTestBetaID, "ref": "beta", "description": "Beta rule",
					"action": "set_cache_settings", "expression": `(http.host eq "beta.example")`,
					"action_parameters": map[string]any{"cache": false}, "enabled": false,
				},
			},
		},
	}
}

func (fake *cacheRulesTransport) Do(_ context.Context, input request) (response, error) {
	fake.t.Helper()
	var body any
	if len(input.Body) > 0 {
		var err error
		body, err = decodeAny(input.Body)
		if err != nil {
			fake.t.Fatalf("decode request body for %s %s: %v", input.Method, input.URL, err)
		}
	}
	fake.requests = append(fake.requests, cacheTestRequest{method: input.Method, url: input.URL, body: body})

	entrypoint := "/zones/" + cacheTestZoneID + "/rulesets/phases/" + cacheRulesPhase + "/entrypoint"
	rulesEndpoint := "/zones/" + cacheTestZoneID + "/rulesets/" + cacheTestRulesetID + "/rules"
	switch {
	case input.Method == http.MethodGet && strings.HasSuffix(input.URL, entrypoint):
		if fake.missing {
			return response{Status: http.StatusNotFound, Headers: make(http.Header)}, nil
		}
		return cacheTestResponse(http.StatusOK, fake.ruleset), nil
	case input.Method == http.MethodPost && strings.HasSuffix(input.URL, rulesEndpoint):
		rule := cacheTestBodyMap(fake.t, body)
		rule["id"] = cacheTestNewID
		fake.ruleset["rules"] = append(cacheRules(fake.ruleset), rule)
		return cacheTestResponse(http.StatusOK, fake.ruleset), nil
	case input.Method == http.MethodPatch && strings.HasPrefix(input.URL, "https://api.example.test"+rulesEndpoint+"/"):
		ruleID := input.URL[strings.LastIndex(input.URL, "/")+1:]
		replacement := cacheTestBodyMap(fake.t, body)
		replacement["id"] = ruleID
		rules := cacheRules(fake.ruleset)
		for index, raw := range rules {
			rule, _ := raw.(map[string]any)
			if stringValue(rule["id"]) == ruleID {
				rules[index] = replacement
				fake.ruleset["rules"] = rules
				return cacheTestResponse(http.StatusOK, fake.ruleset), nil
			}
		}
		fake.t.Fatalf("PATCH targeted unknown cache rule %q", ruleID)
	case input.Method == http.MethodDelete && strings.HasPrefix(input.URL, "https://api.example.test"+rulesEndpoint+"/"):
		ruleID := input.URL[strings.LastIndex(input.URL, "/")+1:]
		kept := make([]any, 0, len(cacheRules(fake.ruleset)))
		for _, raw := range cacheRules(fake.ruleset) {
			rule, _ := raw.(map[string]any)
			if stringValue(rule["id"]) != ruleID {
				kept = append(kept, rule)
			}
		}
		fake.ruleset["rules"] = kept
		return cacheTestResponse(http.StatusOK, fake.ruleset), nil
	case input.Method == http.MethodPost && strings.HasSuffix(input.URL, "/zones/"+cacheTestZoneID+"/rulesets"):
		created := cacheTestBodyMap(fake.t, body)
		created["id"] = cacheTestRulesetID
		rules, _ := created["rules"].([]any)
		if len(rules) == 1 {
			if rule, ok := rules[0].(map[string]any); ok {
				rule["id"] = cacheTestNewID
			}
		}
		fake.ruleset, fake.missing = created, false
		return cacheTestResponse(http.StatusOK, fake.ruleset), nil
	default:
		fake.t.Fatalf("unexpected cache rules request: %s %s", input.Method, input.URL)
	}
	return response{}, nil
}

func cacheTestBodyMap(t *testing.T, body any) map[string]any {
	t.Helper()
	result, ok := body.(map[string]any)
	if !ok {
		t.Fatalf("request body = %#v, want JSON object", body)
	}
	return result
}

func cacheTestResponse(status int, result any) response {
	return response{
		Status: status, Headers: make(http.Header),
		Body: compactJSON(map[string]any{"success": true, "result": result}),
	}
}

func newCacheTestApp(fake *cacheRulesTransport) (*App, *bytes.Buffer, *bytes.Buffer) {
	output, errors := &bytes.Buffer{}, &bytes.Buffer{}
	application := &App{
		ctx: context.Background(), out: output, err: errors,
		env: &Environment{values: map[string]string{}},
	}
	application.client = &Client{
		base: "https://api.example.test", transport: fake,
		debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: errors,
	}
	return application, output, errors
}

func lastCacheMutation(t *testing.T, fake *cacheRulesTransport) cacheTestRequest {
	t.Helper()
	for index := len(fake.requests) - 1; index >= 0; index-- {
		if fake.requests[index].method != http.MethodGet {
			return fake.requests[index]
		}
	}
	t.Fatal("no cache rules mutation was recorded")
	return cacheTestRequest{}
}

func TestCacheRulesCRUDUsesRulesetsAPIWithOfflineTransport(t *testing.T) {
	fake := newCacheRulesTransport(t, false)
	application, output, errorOutput := newCacheTestApp(fake)
	run := func(args ...string) (string, string, error) {
		t.Helper()
		output.Reset()
		errorOutput.Reset()
		err := application.runCacheRules(args)
		return output.String(), errorOutput.String(), err
	}

	listed, _, err := run("list", "--zone", cacheTestZoneID, "--json")
	if err != nil {
		t.Fatalf("list cache rules: %v", err)
	}
	listedValue, err := decodeAny([]byte(listed))
	if err != nil {
		t.Fatalf("decode list output: %v", err)
	}
	if rules, ok := listedValue.([]any); !ok || len(rules) != 2 {
		t.Fatalf("list output = %#v, want two cache rules", listedValue)
	}

	gotRule, _, err := run("get", "alpha", "--zone", cacheTestZoneID, "--json")
	if err != nil {
		t.Fatalf("get cache rule by ref: %v", err)
	}
	gotValue, err := decodeAny([]byte(gotRule))
	if err != nil {
		t.Fatalf("decode get output: %v", err)
	}
	if rule := cacheTestBodyMap(t, gotValue); stringValue(rule["id"]) != cacheTestAlphaID {
		t.Fatalf("get returned rule id %q, want %q", stringValue(rule["id"]), cacheTestAlphaID)
	}

	_, _, err = run(
		"add", "--zone", cacheTestZoneID,
		"--expression", `(http.host eq "new.example")`,
		"--description", "New rule", "--ref", "gamma", "--enabled", "false",
		"--params", `{"cache":true,"edge_ttl":{"mode":"override_origin","default":60}}`,
		"--cache", "false", "--before", "beta", "--json",
	)
	if err != nil {
		t.Fatalf("add cache rule: %v", err)
	}
	mutation := lastCacheMutation(t, fake)
	if mutation.method != http.MethodPost || !strings.HasSuffix(mutation.url, "/rulesets/"+cacheTestRulesetID+"/rules") {
		t.Fatalf("add request = %s %s", mutation.method, mutation.url)
	}
	added := cacheTestBodyMap(t, mutation.body)
	if stringValue(added["action"]) != "set_cache_settings" || stringValue(added["ref"]) != "gamma" || added["enabled"] != false {
		t.Fatalf("add payload core fields = %#v", added)
	}
	params := cacheTestBodyMap(t, added["action_parameters"])
	if params["cache"] != false || stringValue(cacheTestBodyMap(t, params["edge_ttl"])["default"]) != "60" {
		t.Fatalf("add action parameters = %#v", params)
	}
	if before := stringValue(cacheTestBodyMap(t, added["position"])["before"]); before != cacheTestBetaID {
		t.Fatalf("add position.before = %q, want %q", before, cacheTestBetaID)
	}

	paramsFile := filepath.Join(t.TempDir(), "params.json")
	if err := os.WriteFile(paramsFile, []byte(`{"browser_ttl":{"mode":"respect_origin"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = run(
		"update", "gamma", "--zone", cacheTestZoneID,
		"--description=", "--params", "@"+paramsFile, "--cache", "true",
		"--ref", "delta", "--enabled", "true", "--after", "alpha", "--json",
	)
	if err != nil {
		t.Fatalf("update cache rule: %v", err)
	}
	mutation = lastCacheMutation(t, fake)
	if mutation.method != http.MethodPatch || !strings.HasSuffix(mutation.url, "/rules/"+cacheTestNewID) {
		t.Fatalf("update request = %s %s", mutation.method, mutation.url)
	}
	updated := cacheTestBodyMap(t, mutation.body)
	if stringValue(updated["ref"]) != "delta" || updated["description"] != "" || updated["enabled"] != true {
		t.Fatalf("update payload changed fields = %#v", updated)
	}
	params = cacheTestBodyMap(t, updated["action_parameters"])
	if params["cache"] != true || stringValue(cacheTestBodyMap(t, params["browser_ttl"])["mode"]) != "respect_origin" {
		t.Fatalf("update action parameters = %#v", params)
	}
	if after := stringValue(cacheTestBodyMap(t, updated["position"])["after"]); after != cacheTestAlphaID {
		t.Fatalf("update position.after = %q, want %q", after, cacheTestAlphaID)
	}

	for _, toggle := range []struct {
		action string
		want   bool
	}{{"disable", false}, {"enable", true}} {
		if _, _, err := run(toggle.action, "delta", "--zone", cacheTestZoneID, "--json"); err != nil {
			t.Fatalf("%s cache rule: %v", toggle.action, err)
		}
		mutation = lastCacheMutation(t, fake)
		togglePayload := cacheTestBodyMap(t, mutation.body)
		if mutation.method != http.MethodPatch || togglePayload["enabled"] != toggle.want {
			t.Fatalf("%s mutation = %#v", toggle.action, mutation)
		}
		toggleParams := cacheTestBodyMap(t, togglePayload["action_parameters"])
		if toggleParams["cache"] != true || stringValue(cacheTestBodyMap(t, toggleParams["browser_ttl"])["mode"]) != "respect_origin" {
			t.Fatalf("%s discarded existing action parameters: %#v", toggle.action, toggleParams)
		}
	}

	deleteCount := func() int {
		count := 0
		for _, request := range fake.requests {
			if request.method == http.MethodDelete {
				count++
			}
		}
		return count
	}
	_, refusal, err := run("delete", "delta", "--zone", cacheTestZoneID)
	controlled, ok := err.(*exitError)
	if !ok || controlled.code != 2 || !strings.Contains(refusal, "refusing to delete cache rule without --yes") {
		t.Fatalf("delete refusal: err=%v stderr=%q", err, refusal)
	}
	if count := deleteCount(); count != 0 {
		t.Fatalf("refused delete sent %d DELETE request(s)", count)
	}

	if _, _, err := run("delete", "delta", "--zone", cacheTestZoneID, "--yes", "--json"); err != nil {
		t.Fatalf("delete cache rule with confirmation: %v", err)
	}
	mutation = lastCacheMutation(t, fake)
	if mutation.method != http.MethodDelete || !strings.HasSuffix(mutation.url, "/rules/"+cacheTestNewID) {
		t.Fatalf("delete request = %s %s", mutation.method, mutation.url)
	}

	finalList, _, err := run("list", "--zone", cacheTestZoneID, "--json")
	if err != nil {
		t.Fatalf("final cache rules list: %v", err)
	}
	finalValue, err := decodeAny([]byte(finalList))
	if err != nil {
		t.Fatalf("decode final list: %v", err)
	}
	if rules, ok := finalValue.([]any); !ok || len(rules) != 2 {
		t.Fatalf("final list = %#v, want original two rules", finalValue)
	}
}

func TestCacheRuleHumanOutputEscapesControlCharactersOnOneLine(t *testing.T) {
	if got, want := bashQuote("line one\nline two\t\r"), `$'line one\nline two\t\r'`; got != want {
		t.Fatalf("bashQuote control output = %q, want %q", got, want)
	}
	var output bytes.Buffer
	application := &App{out: &output}
	err := application.printCacheRules([]any{map[string]any{
		"id": "rule-id", "description": "trusted\n2. forged", "expression": "true\rfalse",
		"action_parameters": map[string]any{"cache": true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(output.String(), "\n") != 1 || strings.Contains(output.String(), "\r") {
		t.Fatalf("cache rule output is not one physical line: %q", output.String())
	}
	for _, escaped := range []string{`trusted\n2. forged`, `true\rfalse`} {
		if !strings.Contains(output.String(), escaped) {
			t.Errorf("cache rule output missing escaped text %q: %q", escaped, output.String())
		}
	}
}

func TestCacheRulesAddCreatesMissingEntrypointOffline(t *testing.T) {
	t.Run("default rule and first position", func(t *testing.T) {
		fake := newCacheRulesTransport(t, true)
		application, _, _ := newCacheTestApp(fake)
		if err := application.runCacheRules([]string{
			"add", "--zone", cacheTestZoneID, "--expression", "true", "--first", "--ref", "created",
		}); err != nil {
			t.Fatalf("create missing cache rules entrypoint: %v", err)
		}
		mutation := lastCacheMutation(t, fake)
		if mutation.method != http.MethodPost || !strings.HasSuffix(mutation.url, "/zones/"+cacheTestZoneID+"/rulesets") {
			t.Fatalf("entrypoint creation request = %s %s", mutation.method, mutation.url)
		}
		payload := cacheTestBodyMap(t, mutation.body)
		if payload["kind"] != "zone" || payload["phase"] != cacheRulesPhase {
			t.Fatalf("entrypoint payload = %#v", payload)
		}
		rules, _ := payload["rules"].([]any)
		if len(rules) != 1 {
			t.Fatalf("entrypoint rules = %#v", rules)
		}
		rule := cacheTestBodyMap(t, rules[0])
		if _, exists := rule["position"]; exists {
			t.Fatalf("first rule unexpectedly included a relative position: %#v", rule)
		}
		if cacheTestBodyMap(t, rule["action_parameters"])["cache"] != true {
			t.Fatalf("first rule did not default to cache=true: %#v", rule)
		}
	})

	t.Run("relative position fails closed", func(t *testing.T) {
		fake := newCacheRulesTransport(t, true)
		application, _, _ := newCacheTestApp(fake)
		err := application.runCacheRules([]string{
			"add", "--zone", cacheTestZoneID, "--expression", "true", "--before", "alpha",
		})
		if err == nil || !strings.Contains(err.Error(), "Cannot position a cache rule") {
			t.Fatalf("relative position error = %v", err)
		}
		for _, request := range fake.requests {
			if request.method != http.MethodGet {
				t.Fatalf("relative position sent mutation: %s %s", request.method, request.url)
			}
		}
	})
}

func TestCacheRulePositionAndParameterParity(t *testing.T) {
	ruleset := newCacheRulesTransport(t, false).ruleset
	positions := []struct {
		name    string
		options cacheOptions
		key     string
		value   any
	}{
		{"before ref", cacheOptions{positionType: "before", positionValue: "beta"}, "before", cacheTestBetaID},
		{"after id", cacheOptions{positionType: "after", positionValue: cacheTestAlphaID}, "after", cacheTestAlphaID},
		{"first", cacheOptions{positionType: "before"}, "before", cacheTestAlphaID},
		{"last", cacheOptions{positionType: "after"}, "after", cacheTestBetaID},
		{"index", cacheOptions{positionType: "index", positionValue: "2"}, "index", 2},
	}
	for _, test := range positions {
		t.Run(test.name, func(t *testing.T) {
			position, err := cachePosition(ruleset, test.options)
			if err != nil {
				t.Fatalf("cachePosition failed: %v", err)
			}
			if !jsonEqual(position[test.key], test.value) {
				t.Fatalf("position = %#v, want %s=%v", position, test.key, test.value)
			}
		})
	}
	for _, value := range []string{"0", "+1", "not-a-number"} {
		if _, err := cachePosition(ruleset, cacheOptions{positionType: "index", positionValue: value}); err == nil {
			t.Fatalf("cachePosition accepted invalid index %q", value)
		}
	}
	if _, err := parseCacheOptions([]string{"--first", "--last"}, cacheTestZoneID); err == nil {
		t.Fatal("parseCacheOptions accepted conflicting position flags")
	}
	for _, test := range []struct {
		flag string
		kind string
	}{{"--before=", "before"}, {"--after=", "after"}} {
		options, err := parseCacheOptions([]string{test.flag}, cacheTestZoneID)
		if err != nil {
			t.Fatalf("parseCacheOptions(%q): %v", test.flag, err)
		}
		if options.positionType != test.kind || options.positionValue != "" {
			t.Fatalf("parseCacheOptions(%q) position = %q/%q", test.flag, options.positionType, options.positionValue)
		}
	}

	params, err := cacheParams(cacheOptions{params: `{"cache":true,"respect_strong_etags":true}`, cache: "false"})
	if err != nil {
		t.Fatalf("cacheParams failed: %v", err)
	}
	if params["cache"] != false || params["respect_strong_etags"] != true {
		t.Fatalf("cacheParams = %#v, want --cache override with other parameters retained", params)
	}
	defaultParams, err := cacheParams(cacheOptions{})
	if err != nil || defaultParams["cache"] != true {
		t.Fatalf("default cacheParams = %#v, %v; want cache=true", defaultParams, err)
	}
	if _, err := cacheParams(cacheOptions{params: `[]`}); err == nil {
		t.Fatal("cacheParams accepted a non-object JSON value")
	}
}

func TestCacheRulesMalformedResponsesFailClosedOffline(t *testing.T) {
	t.Run("missing rules list is empty JSON array", func(t *testing.T) {
		application, output, _ := newCacheTestApp(&cacheRulesTransport{
			t: t, ruleset: map[string]any{"id": cacheTestRulesetID, "phase": cacheRulesPhase},
		})
		if err := application.runCacheRules([]string{"list", "--zone", cacheTestZoneID, "--json"}); err != nil {
			t.Fatalf("list ruleset without rules: %v", err)
		}
		value, err := decodeAny(output.Bytes())
		if err != nil {
			t.Fatalf("decode list output: %v", err)
		}
		if rules, ok := value.([]any); !ok || len(rules) != 0 {
			t.Fatalf("list output = %#v, want []", value)
		}
	})

	t.Run("update response must contain requested rule", func(t *testing.T) {
		initial := newCacheRulesTransport(t, false).ruleset
		requests := 0
		application := &App{
			ctx: context.Background(), out: &bytes.Buffer{}, err: &bytes.Buffer{},
			env: &Environment{values: map[string]string{}},
		}
		application.client = &Client{
			base: "https://api.example.test",
			transport: transportFunc(func(_ context.Context, input request) (response, error) {
				requests++
				switch input.Method {
				case http.MethodGet:
					return cacheTestResponse(http.StatusOK, initial), nil
				case http.MethodPatch:
					return cacheTestResponse(http.StatusOK, map[string]any{
						"id":    cacheTestRulesetID,
						"rules": []any{map[string]any{"id": cacheTestBetaID, "ref": "beta"}},
					}), nil
				default:
					t.Fatalf("unexpected request: %s %s", input.Method, input.URL)
					return response{}, nil
				}
			}),
			debug: func(string, ...any) {}, sleep: func(time.Duration) {},
		}
		err := application.runCacheRules([]string{
			"update", "alpha", "--zone", cacheTestZoneID, "--description", "changed",
		})
		if err == nil || !strings.Contains(err.Error(), "Could not find cache rule") {
			t.Fatalf("update malformed-response error = %v", err)
		}
		if requests != 2 {
			t.Fatalf("update made %d request(s), want GET then PATCH", requests)
		}
	})
}
