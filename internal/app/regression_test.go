package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOptionalAuthIgnoresMalformedCredentials(t *testing.T) {
	tests := []map[string]string{
		{"CF_API_KEY": "incomplete"},
		{"CF_API_EMAIL": "missing-key@example.com"},
		{"CF_API_TOKEN": "bad\nvalue"},
		{"CF_API_KEY": "bad\rvalue", "CF_API_EMAIL": "user@example.com"},
	}
	for _, values := range tests {
		auth, err := configureAuth(&Environment{values: values}, false)
		if err != nil {
			t.Fatalf("optional auth rejected %v: %v", values, err)
		}
		if auth.mode != authNone {
			t.Fatalf("optional malformed auth mode = %v, want none", auth.mode)
		}
	}

	valid, err := configureAuth(&Environment{values: map[string]string{"CF_API_TOKEN": "valid-token"}}, false)
	if err != nil || valid.mode != authToken {
		t.Fatalf("optional valid auth = %#v, %v; want token auth", valid, err)
	}
	if _, err := configureAuth(&Environment{values: map[string]string{"CF_API_KEY": "incomplete"}}, true); err == nil {
		t.Fatal("required auth accepted an incomplete global-key configuration")
	}
}

func TestDotEnvSupportsSafeFallbacksCommentsAndLongLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	longValue := strings.Repeat("x", 128*1024)
	contents := strings.Join([]string{
		`DOUBLE="${EMPTY:-fallback value}" # trailing comment`,
		`SINGLE='literal # value' # trailing comment`,
		`PRESENT=${PRESENT:-other}`,
		`NESTED=${MISSING:-${PRESENT:-other}}`,
		`COMMAND=$(printf should-not-run)`,
		`LONG=` + longValue,
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write dotenv fixture: %v", err)
	}
	parsed, err := parseDotEnv(path, map[string]string{"EMPTY": "", "PRESENT": "from-environment"})
	if err != nil {
		t.Fatalf("parseDotEnv failed: %v", err)
	}
	want := map[string]string{
		"DOUBLE": "fallback value", "SINGLE": "literal # value", "PRESENT": "from-environment",
		"NESTED": "from-environment", "COMMAND": "$(printf should-not-run)", "LONG": longValue,
	}
	for name, expected := range want {
		if parsed[name] != expected {
			t.Errorf("%s = %q, want %q", name, parsed[name], expected)
		}
	}
}

func TestSettingsZonesRejectMalformedPaginationMetadata(t *testing.T) {
	client := &Client{
		base: "https://api.example.test",
		transport: transportFunc(func(context.Context, request) (response, error) {
			return response{
				Status: http.StatusOK, Headers: make(http.Header),
				Body: []byte(`{"success":true,"result":[],"result_info":{"total_pages":"many"}}`),
			}, nil
		}),
		debug: func(string, ...any) {}, sleep: func(time.Duration) {},
	}
	app := &App{
		ctx: context.Background(), env: &Environment{values: map[string]string{}}, client: client,
	}
	_, err := app.fetchSettingsZones(&settingsOptions{accountRef: testAccountID})
	if err == nil || !strings.Contains(err.Error(), "invalid zone pagination metadata") {
		t.Fatalf("fetchSettingsZones error = %v, want malformed-pagination failure", err)
	}
}

func TestDNSTunnelFallbackUsesCachedAccountName(t *testing.T) {
	cacheRoot := t.TempDir()
	auth := authConfig{mode: authToken, token: "test-token", headers: []header{{Name: "Authorization", Value: "Bearer test-token"}}}
	app := &App{
		ctx: context.Background(), auth: auth,
		env: &Environment{values: map[string]string{"CF_ACCOUNT_ID": testAccountID, "CF_COMPLETION_CACHE_DIR": cacheRoot}},
	}
	cacheFile := app.accountCacheFile()
	if err := os.MkdirAll(filepath.Dir(cacheFile), 0o700); err != nil {
		t.Fatalf("create account cache directory: %v", err)
	}
	cache := "#cf-account-cache-v1\t" + app.credentialFingerprint() + "\t1\n" + testAccountID + "\tPrimary Account\n"
	if err := os.WriteFile(cacheFile, []byte(cache), 0o600); err != nil {
		t.Fatalf("write account cache: %v", err)
	}
	app.client = &Client{
		base: "https://api.example.test", auth: auth,
		transport: transportFunc(func(_ context.Context, input request) (response, error) {
			if strings.Contains(input.URL, "/zones/") {
				return response{Status: http.StatusForbidden, Headers: make(http.Header), Body: []byte(`{"success":false,"errors":[{"message":"denied"}]}`)}, nil
			}
			return response{Status: http.StatusOK, Headers: make(http.Header), Body: []byte(`{"success":true,"result":{"name":"office","status":"healthy"}}`)}, nil
		}),
		debug: func(string, ...any) {}, sleep: func(time.Duration) {},
	}
	annotation, ok := app.tunnelAnnotation("0123456789abcdef0123456789abcdef", "11111111-2222-4333-8444-555555555555")
	if !ok || !strings.Contains(annotation, "account=Primary Account") {
		t.Fatalf("tunnel annotation = %q, %v; want cached account name", annotation, ok)
	}
}

func TestKVPutWithMetadataStreamsExactBytes(t *testing.T) {
	value := []byte{0x00, 0x89, 0xff, 0xfe, 'A'}
	path := filepath.Join(t.TempDir(), `value;quoted"\binary`)
	if err := os.WriteFile(path, value, 0o600); err != nil {
		t.Fatal(err)
	}
	var snapshotPath string
	app := &App{
		ctx: context.Background(), out: &bytes.Buffer{}, err: &bytes.Buffer{},
		client: &Client{
			base: "https://api.example.test",
			transport: transportFunc(func(_ context.Context, input request) (response, error) {
				if !strings.HasSuffix(input.URL, "?expiration_ttl=60") {
					t.Fatalf("request URL = %q, want expiration_ttl query", input.URL)
				}
				if input.Body != nil || input.BodyPath != "" || len(input.Forms) != 2 {
					t.Fatalf("request body = bytes:%d path:%q forms:%v, want two multipart forms", len(input.Body), input.BodyPath, input.Forms)
				}
				valuePart, err := parseFormPart(input.Forms[0])
				if err != nil {
					t.Fatalf("parse value form: %v", err)
				}
				if valuePart.name != "value" || !valuePart.file || valuePart.attachment || valuePart.path == path {
					t.Fatalf("value form = %#v, want private snapshot distinct from %q", valuePart, path)
				}
				snapshotPath = valuePart.path
				if err := os.Truncate(path, maxKVValueBytes+1); err != nil {
					t.Fatalf("grow source after helper validation: %v", err)
				}
				data, err := os.ReadFile(valuePart.path)
				if err != nil || !bytes.Equal(data, value) {
					t.Fatalf("multipart value = %v, %v; want %v", data, err, value)
				}
				metadataPart, err := parseFormPart(input.Forms[1])
				if err != nil || metadataPart.name != "metadata" || metadataPart.value != `{"kind":"binary"}` || metadataPart.file {
					t.Fatalf("metadata form = %#v, %v", metadataPart, err)
				}
				return response{Status: http.StatusOK, Headers: make(http.Header), Body: []byte(`{"success":true,"result":{}}`)}, nil
			}),
			debug: func(string, ...any) {}, sleep: func(time.Duration) {},
		},
	}
	if err := app.putKVValueInputWithOptions(testAccountID, "fedcba9876543210fedcba9876543210", "image", kvValueInput{filePath: path}, 60, 0, map[string]any{"kind": "binary"}, 0); err != nil {
		t.Fatalf("putKVValueInputWithOptions failed: %v", err)
	}
	if snapshotPath == "" {
		t.Fatal("metadata write did not use a private snapshot")
	}
	if _, err := os.Stat(snapshotPath); !os.IsNotExist(err) {
		t.Fatalf("metadata snapshot still exists after helper return: %v", err)
	}
}

func TestKVDirectFileAndStdinWritesUseBoundedMemoryPaths(t *testing.T) {
	namespaceID := "fedcba9876543210fedcba9876543210"
	filePath := filepath.Join(t.TempDir(), "value.bin")
	fileValue := []byte{0x00, 0x89, 0xff, 'f'}
	if err := os.WriteFile(filePath, fileValue, 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		args []string
		in   io.Reader
		want []byte
	}{
		{name: "file", args: []string{"--file", filePath, namespaceID, "file-key"}, in: strings.NewReader(""), want: fileValue},
		{name: "stdin", args: []string{"--stdin", namespaceID, "stdin-key"}, in: bytes.NewReader([]byte("stdin-value")), want: []byte("stdin-value")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var observedPath string
			app := &App{
				ctx: context.Background(), in: test.in, out: &bytes.Buffer{}, err: &bytes.Buffer{},
				env: &Environment{values: map[string]string{"CF_ACCOUNT_ID": testAccountID}},
				client: &Client{
					base: "https://api.example.test",
					transport: transportFunc(func(_ context.Context, input request) (response, error) {
						if input.Body != nil || input.BodyPath == "" {
							t.Fatalf("request body storage = bytes:%d path:%q, want a file path", len(input.Body), input.BodyPath)
						}
						observedPath = input.BodyPath
						data, err := os.ReadFile(input.BodyPath)
						if err != nil {
							t.Fatalf("read request body path: %v", err)
						}
						if !bytes.Equal(data, test.want) {
							t.Fatalf("request body = %q, want %q", data, test.want)
						}
						return response{Status: http.StatusOK, Headers: make(http.Header), Body: []byte(`{"success":true,"result":null}`)}, nil
					}),
					debug: func(string, ...any) {}, sleep: func(time.Duration) {},
				},
			}
			if err := app.runKVSet(test.args); err != nil {
				t.Fatalf("runKVSet failed: %v", err)
			}
			if observedPath == "" {
				t.Fatalf("%s request did not use a spool path", test.name)
			}
			if test.name == "file" && observedPath == filePath {
				t.Fatalf("file request path = mutable source %q, want private snapshot", observedPath)
			}
			if _, err := os.Stat(observedPath); !os.IsNotExist(err) {
				t.Fatalf("%s spool still exists after request: %v", test.name, err)
			}
		})
	}
}

func TestKVKeySpoolPreservesKeysAndBulkChunking(t *testing.T) {
	spool, err := newKVKeySpool()
	if err != nil {
		t.Fatalf("newKVKeySpool failed: %v", err)
	}
	defer spool.close()
	for index := 0; index < kvBulkChunkSize+1; index++ {
		key := "key-" + stringValue(index)
		if index == 0 {
			key = "key-with\nnewline"
		}
		if err := spool.add(key); err != nil {
			t.Fatalf("spool key %d: %v", index, err)
		}
	}

	var requestSizes []int
	app := &App{
		ctx: context.Background(), out: &bytes.Buffer{}, err: &bytes.Buffer{}, sleep: func(time.Duration) {},
		client: &Client{
			base: "https://api.example.test",
			transport: transportFunc(func(_ context.Context, input request) (response, error) {
				root, err := decodeAny(input.Body)
				if err != nil {
					t.Fatalf("decode bulk-delete request: %v", err)
				}
				keys, _ := root.([]any)
				requestSizes = append(requestSizes, len(keys))
				body := []byte(fmt.Sprintf(`{"success":true,"result":{"successful_key_count":%d,"unsuccessful_keys":[]}}`, len(keys)))
				return response{Status: http.StatusOK, Headers: make(http.Header), Body: body}, nil
			}),
			debug: func(string, ...any) {}, sleep: func(time.Duration) {},
		},
	}
	deleted, err := app.bulkDeleteKVSpool(testAccountID, "fedcba9876543210fedcba9876543210", spool, 0, spool.count, false)
	if err != nil {
		t.Fatalf("bulkDeleteKVSpool failed: %v", err)
	}
	if deleted != kvBulkChunkSize+1 || len(requestSizes) != 2 || requestSizes[0] != kvBulkChunkSize || requestSizes[1] != 1 {
		t.Fatalf("deleted=%d request sizes=%v; want %d in [10000,1]", deleted, requestSizes, kvBulkChunkSize+1)
	}
	var first string
	if err := spool.visit(1, func(key string) error { first = key; return nil }); err != nil {
		t.Fatalf("read first spooled key: %v", err)
	}
	if first != "key-with\nnewline" {
		t.Fatalf("first spooled key = %q, want embedded newline preserved", first)
	}
}

func TestKVGlobMatchingSupportsBashClassesAndEscapes(t *testing.T) {
	tests := []struct {
		pattern string
		value   string
		want    bool
	}{
		{pattern: `a\*b`, value: `a*b`, want: true},
		{pattern: `user:[[:digit:]]*`, value: `user:123`, want: true},
		{pattern: `[[:upper:]][[:lower:]]`, value: `Éx`, want: true},
		{pattern: `[![:digit:]]*`, value: `abc`, want: true},
		{pattern: `[[:space:]]`, value: "\t", want: true},
		{pattern: `[[:punct:]]`, value: `$`, want: true},
		{pattern: `[a\-c]`, value: `b`, want: false},
		{pattern: `[a\-c]`, value: `-`, want: true},
		{pattern: `user:[[:digit:]]*`, value: `user:none`, want: false},
		{pattern: `[`, value: `[`, want: true},
		{pattern: `path/*`, value: `path/to/key`, want: true},
	}
	for _, test := range tests {
		if got := shellGlobMatch(test.pattern, test.value); got != test.want {
			t.Errorf("shellGlobMatch(%q, %q) = %t, want %t", test.pattern, test.value, got, test.want)
		}
	}
	if got := kvGlobPrefix(`a\*b`); got != `a*b` {
		t.Fatalf("escaped-wildcard prefix = %q, want %q", got, `a*b`)
	}
}

func TestKVJSONRequestUsesConfiguredRetryCount(t *testing.T) {
	attempts := 0
	client := &Client{
		transport: transportFunc(func(context.Context, request) (response, error) {
			attempts++
			if attempts == 1 {
				return response{Status: http.StatusTooManyRequests, Headers: http.Header{"Retry-After": []string{"0"}}}, nil
			}
			if attempts == 2 {
				return response{Status: http.StatusServiceUnavailable, Headers: make(http.Header)}, nil
			}
			return response{Status: http.StatusOK, Headers: make(http.Header), Body: []byte(`{"success":true,"result":[]}`)}, nil
		}),
		debug: func(string, ...any) {},
		sleep: func(time.Duration) {},
	}
	app := &App{
		ctx:    context.Background(),
		env:    &Environment{values: map[string]string{"CF_KV_BULK_RETRIES": "2"}},
		client: client,
	}
	options, err := app.parseKVOptions(nil)
	if err != nil {
		t.Fatalf("parseKVOptions failed: %v", err)
	}
	if _, err := app.kvJSONRequest(http.MethodGet, "https://example.test/keys", nil, "", options.retries); err != nil {
		t.Fatalf("kvJSONRequest failed: %v", err)
	}
	if attempts != 3 {
		t.Fatalf("request attempts = %d, want 3", attempts)
	}
}

func TestResourceLookupsUseConfiguredRetriesAndPermissionHints(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		hint     string
		lookup   func(*App) error
		response string
	}{
		{
			name: "accounts", path: "/accounts?", hint: "account-listing access",
			lookup: func(app *App) error {
				_, err := app.fetchAccounts(context.Background())
				return err
			},
			response: `{"success":true,"result":[],"result_info":{"total_pages":1}}`,
		},
		{
			name: "namespaces", path: "/storage/kv/namespaces?", hint: "Workers KV permissions",
			lookup: func(app *App) error {
				_, err := app.fetchKVNamespaces(context.Background(), testAccountID)
				return err
			},
			response: `{"success":true,"result":[],"result_info":{"total_pages":1}}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name+" retry", func(t *testing.T) {
			attempts := 0
			app := &App{
				env: &Environment{values: map[string]string{"CF_KV_BULK_RETRIES": "1"}},
				client: &Client{
					base: "https://api.example.test",
					transport: transportFunc(func(_ context.Context, input request) (response, error) {
						if !strings.Contains(input.URL, test.path) {
							t.Fatalf("request URL = %q, want path containing %q", input.URL, test.path)
						}
						attempts++
						if attempts == 1 {
							return response{Status: http.StatusTooManyRequests, Headers: http.Header{"Retry-After": []string{"0"}}}, nil
						}
						return response{Status: http.StatusOK, Headers: make(http.Header), Body: []byte(test.response)}, nil
					}),
					debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: &bytes.Buffer{},
				},
			}
			if err := test.lookup(app); err != nil {
				t.Fatalf("lookup failed after retry: %v", err)
			}
			if attempts != 2 {
				t.Fatalf("lookup attempts = %d, want 2", attempts)
			}
		})

		t.Run(test.name+" hint", func(t *testing.T) {
			app := &App{
				env: &Environment{values: map[string]string{}},
				client: &Client{
					base: "https://api.example.test",
					transport: transportFunc(func(context.Context, request) (response, error) {
						return response{Status: http.StatusForbidden, Headers: make(http.Header), Body: []byte(`{"success":false,"errors":[{"message":"denied"}]}`)}, nil
					}),
					debug: func(string, ...any) {}, sleep: func(time.Duration) {},
				},
			}
			err := test.lookup(app)
			if err == nil || !strings.Contains(err.Error(), "Hint:") || !strings.Contains(err.Error(), test.hint) {
				t.Fatalf("lookup error = %v, want permission hint containing %q", err, test.hint)
			}
		})
	}
}

func TestUseDisplaysCachedAccountNameForIDs(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, ".env")
	auth := authConfig{mode: authToken, token: "test-token"}
	app := &App{
		ctx: context.Background(), auth: auth, out: &bytes.Buffer{},
		env: &Environment{
			values:     map[string]string{"CF_ACCOUNT_ID": testAccountID, "CF_COMPLETION_CACHE_DIR": directory},
			configFile: configPath,
		},
	}
	cacheFile := app.accountCacheFile()
	if err := os.MkdirAll(filepath.Dir(cacheFile), 0o700); err != nil {
		t.Fatal(err)
	}
	cache := "#cf-account-cache-v1\t" + app.credentialFingerprint() + "\t1\n" + testAccountID + "\tPrimary Account\n"
	if err := os.WriteFile(cacheFile, []byte(cache), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := app.runUse(nil); err != nil {
		t.Fatal(err)
	}
	if got := app.out.(*bytes.Buffer).String(); !strings.Contains(got, "Default account: Primary Account ("+testAccountID+")") {
		t.Fatalf("use output = %q, want cached account name", got)
	}
	app.out.(*bytes.Buffer).Reset()
	if err := app.runUse([]string{testAccountID}); err != nil {
		t.Fatal(err)
	}
	if got := app.out.(*bytes.Buffer).String(); !strings.Contains(got, "Using account: Primary Account ("+testAccountID+")") {
		t.Fatalf("use selection output = %q, want cached account name", got)
	}
}

func TestDNSWriteAcceptsAttachedProxyAndTTLFlags(t *testing.T) {
	app := &App{env: &Environment{values: map[string]string{}}}
	options, err := app.parseDNSWrite([]string{"www.example.com", "A", "192.0.2.1", "--proxied=false", "--ttl=300"})
	if err != nil {
		t.Fatalf("parseDNSWrite failed: %v", err)
	}
	if options.proxied || !options.proxiedExplicit {
		t.Fatalf("proxied = %v, explicit = %v; want false, true", options.proxied, options.proxiedExplicit)
	}
	if options.ttl != 300 || !options.ttlExplicit {
		t.Fatalf("ttl = %d, explicit = %v; want 300, true", options.ttl, options.ttlExplicit)
	}
}

func TestDNSLookupFallsBackToHostAndGetent(t *testing.T) {
	t.Run("host", func(t *testing.T) {
		directory := t.TempDir()
		writeTestExecutable(t, directory, "host", `#!/bin/sh
printf '%s\n' 'www.example.com is an alias for origin.example.com.' 'origin.example.com has address 192.0.2.10' 'origin.example.com has IPv6 address 2001:db8::10'
`)
		t.Setenv("PATH", directory)
		app := &App{ctx: context.Background()}
		records, status := app.lookupDNSRecords("www.example.com")
		if status != 0 {
			t.Fatalf("lookup status = %d, want 0", status)
		}
		joined := strings.Join(records, "\n")
		for _, expected := range []string{
			"CNAME www.example.com -> origin.example.com  source=dns",
			"A origin.example.com -> 192.0.2.10  source=dns",
			"AAAA origin.example.com -> 2001:db8::10  source=dns",
		} {
			if !strings.Contains(joined, expected) {
				t.Errorf("lookup output missing %q:\n%s", expected, joined)
			}
		}
	})

	t.Run("getent", func(t *testing.T) {
		directory := t.TempDir()
		writeTestExecutable(t, directory, "getent", `#!/bin/sh
printf '%s\n' '192.0.2.20 STREAM www.example.com' '192.0.2.20 DGRAM www.example.com' '2001:db8::20 STREAM www.example.com'
`)
		t.Setenv("PATH", directory)
		app := &App{ctx: context.Background()}
		records, status := app.lookupDNSRecords("www.example.com")
		if status != 0 {
			t.Fatalf("lookup status = %d, want 0", status)
		}
		if len(records) != 2 {
			t.Fatalf("lookup records = %v, want one A and one AAAA", records)
		}
	})
}

func writeTestExecutable(t *testing.T, directory, name, contents string) {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(contents), 0o755); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func TestWordPressStatusRejectsDriftAndMissingPairIDs(t *testing.T) {
	newStatus := func(t *testing.T, configured ...wordpressOptions) (map[string]any, map[string]any, map[string]any) {
		t.Helper()
		options := wordpressOptions{edgeTTL: 900, staleWhileRevalidate: 30, staleIfError: 86400}
		if len(configured) != 0 {
			options = configured[0]
		}
		policy, err := buildWordPressPolicy([]string{"www.example.com"}, options)
		if err != nil {
			t.Fatalf("buildWordPressPolicy failed: %v", err)
		}
		policy.request["candidate"]["id"] = "candidate-id"
		policy.request["bypass"]["id"] = "bypass-id"
		policy.response["safe_response"]["id"] = "safe-id"
		policy.response["unsafe_response"]["id"] = "unsafe-id"
		requestRuleset := map[string]any{"id": "request-id", "phase": wpRequestPhase, "rules": []any{policy.request["candidate"], policy.request["bypass"]}}
		responseRuleset := map[string]any{"id": "response-id", "phase": wpResponsePhase, "rules": []any{policy.response["safe_response"], policy.response["unsafe_response"]}}
		return wpStatus(zoneRef{ID: "zone-id", Name: "example.com"}, requestRuleset, responseRuleset), requestRuleset, responseRuleset
	}

	status, _, _ := newStatus(t)
	if status["healthy"] != true {
		t.Fatalf("canonical status healthy = %v, want true", status["healthy"])
	}
	customStatus, _, _ := newStatus(t, wordpressOptions{
		edgeTTL: 1200, staleWhileRevalidate: 60, staleIfError: 7200,
		extraBypassCookies: []string{"member_session"}, extraBypassPathPrefixes: []string{"/members"},
	})
	if customStatus["healthy"] != true {
		t.Fatalf("canonical custom-bypass status healthy = %v, want true", customStatus["healthy"])
	}

	_, requestRuleset, responseRuleset := newStatus(t)
	delete(requestRuleset["rules"].([]any)[0].(map[string]any), "id")
	if got := wpStatus(zoneRef{}, requestRuleset, responseRuleset)["healthy"]; got != false {
		t.Fatalf("status with missing paired ID healthy = %v, want false", got)
	}

	_, requestRuleset, responseRuleset = newStatus(t)
	responseRuleset["phase"] = "wrong_phase"
	if got := wpStatus(zoneRef{}, requestRuleset, responseRuleset)["healthy"]; got != false {
		t.Fatalf("status with wrong response phase healthy = %v, want false", got)
	}

	_, requestRuleset, responseRuleset = newStatus(t)
	safe := responseRuleset["rules"].([]any)[0].(map[string]any)
	parameters := safe["action_parameters"].(map[string]any)
	delete(parameters, "stale-if-error")
	if got := wpStatus(zoneRef{}, requestRuleset, responseRuleset)["healthy"]; got != false {
		t.Fatalf("status with incomplete safe-response directives healthy = %v, want false", got)
	}

	mutations := []struct {
		name   string
		phase  string
		index  int
		mutate func(string) string
	}{
		{name: "candidate weakened", phase: "request", index: 0, mutate: func(expression string) string { return expression + " or true" }},
		{name: "bypass widened", phase: "request", index: 1, mutate: func(expression string) string { return expression + " or true" }},
		{name: "safe response widened", phase: "response", index: 0, mutate: func(expression string) string { return expression + " or true" }},
		{name: "unsafe response disabled", phase: "response", index: 1, mutate: func(expression string) string { return expression + " and false" }},
	}
	for _, test := range mutations {
		t.Run(test.name, func(t *testing.T) {
			_, requestRuleset, responseRuleset := newStatus(t)
			ruleset := requestRuleset
			if test.phase == "response" {
				ruleset = responseRuleset
			}
			rule := ruleset["rules"].([]any)[test.index].(map[string]any)
			rule["expression"] = test.mutate(stringValue(rule["expression"]))
			if got := wpStatus(zoneRef{}, requestRuleset, responseRuleset)["healthy"]; got != false {
				t.Fatalf("mutated status healthy = %v, want false", got)
			}
		})
	}
}

func TestWordPressPolicyNumbersAreDeferredAndDoubleDashIsLiteral(t *testing.T) {
	app := &App{env: &Environment{values: map[string]string{"CF_WORDPRESS_EDGE_TTL": "invalid"}}}
	options, err := app.parseWordPressOptions(nil)
	if err != nil {
		t.Fatalf("status/remove option parsing rejected deployment-only environment: %v", err)
	}
	if err := wpPreparePolicyNumbers(&options); err == nil {
		t.Fatal("policy preparation accepted an invalid edge TTL")
	}

	_, err = app.parseWordPressOptions([]string{"--", "one.example.com,two.example.com"})
	if err == nil {
		t.Fatal("literal comma-containing argument after -- was split into separate hosts")
	}
	if !strings.Contains(err.Error(), "one.example.com,two.example.com") {
		t.Fatalf("literal argument was not preserved in error: %v", err)
	}
}

func TestWordPressHumanStatusIncludesTTLAndRuleDetails(t *testing.T) {
	var stdout, stderr bytes.Buffer
	app := &App{out: &stdout, err: &stderr}
	app.printWordPressStatus(map[string]any{
		"configured": true,
		"healthy":    true,
		"zone":       map[string]any{"id": "zone-id", "name": "example.com"},
		"hosts":      []any{"www.example.com"},
		"settings":   map[string]any{"edge_ttl": 900, "stale_while_revalidate": 30, "stale_if_error": 86400},
		"rules": map[string]any{
			"candidate": []any{map[string]any{"id": "candidate-id", "ref": wpCanonicalRefs["candidate"], "enabled": true}},
		},
	})
	output := stdout.String()
	if !strings.Contains(output, "Edge TTL: 900s; stale-while-revalidate: 30s; stale-if-error: 86400s") {
		t.Fatalf("human status missing TTL settings:\n%s", output)
	}
	if !strings.Contains(output, "candidate: enabled  id=candidate-id  ref="+wpCanonicalRefs["candidate"]) {
		t.Fatalf("human status missing rule details:\n%s", output)
	}
}
