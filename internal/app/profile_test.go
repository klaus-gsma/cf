package app

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

type profileTestRequest struct {
	method string
	url    string
	body   map[string]any
}

type profileTestTransport struct {
	requests []profileTestRequest
	reply    response
}

func (transport *profileTestTransport) Do(_ context.Context, input request) (response, error) {
	captured := profileTestRequest{method: input.Method, url: input.URL}
	if len(input.Body) > 0 {
		if err := decodeJSON(input.Body, &captured.body); err != nil {
			return response{}, err
		}
	}
	transport.requests = append(transport.requests, captured)
	return transport.reply, nil
}

func profileTestResult() map[string]any {
	return map[string]any{
		"id":                                "user-123",
		"email":                             "ada@example.com",
		"first_name":                        "Ada",
		"last_name":                         "Lovelace",
		"country":                           "GB",
		"telephone":                         "+44 20 7946 0958",
		"zipcode":                           "SW1A 1AA",
		"two_factor_authentication_enabled": true,
	}
}

func profileTestResponse(status int, success bool, result any, errors []any) response {
	return response{
		Status:  status,
		Headers: make(http.Header),
		Body: compactJSON(map[string]any{
			"success":  success,
			"errors":   errors,
			"messages": []any{},
			"result":   result,
		}),
	}
}

func newProfileTestApp(reply response) (*App, *profileTestTransport, *bytes.Buffer, *bytes.Buffer) {
	output, errors := &bytes.Buffer{}, &bytes.Buffer{}
	requestTransport := &profileTestTransport{reply: reply}
	application := &App{
		ctx: context.Background(), in: strings.NewReader(""), out: output, err: errors,
		env: &Environment{values: map[string]string{}},
	}
	application.client = &Client{
		base: "https://api.example.test", transport: requestTransport,
		debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: errors,
	}
	return application, requestTransport, output, errors
}

const profileTextOutput = "Name: Ada Lovelace\n" +
	"Email: ada@example.com\n" +
	"Country: GB\n" +
	"Telephone: +44 20 7946 0958\n" +
	"Zipcode: SW1A 1AA\n"

func TestProfileGetAliasesUseUserEndpointAndExactTextOutput(t *testing.T) {
	for _, args := range [][]string{
		{"profile"},
		{"profile", "get"},
		{"profile", "show"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			application, requestTransport, output, _ := newProfileTestApp(
				profileTestResponse(http.StatusOK, true, profileTestResult(), nil),
			)
			if err := application.dispatch(args); err != nil {
				t.Fatalf("%v failed: %v", args, err)
			}
			if len(requestTransport.requests) != 1 {
				t.Fatalf("requests = %#v, want one GET /user", requestTransport.requests)
			}
			gotRequest := requestTransport.requests[0]
			if gotRequest.method != http.MethodGet || gotRequest.url != "https://api.example.test/user" || gotRequest.body != nil {
				t.Fatalf("request = %#v, want bodyless GET /user", gotRequest)
			}
			if got := output.String(); got != profileTextOutput {
				t.Fatalf("profile output:\n%s\nwant:\n%s", got, profileTextOutput)
			}
		})
	}
}

func TestProfileGetJSONWritesCompleteResultObject(t *testing.T) {
	for _, args := range [][]string{
		{"profile", "--json"},
		{"profile", "get", "--json"},
		{"profile", "show", "--json"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			result := profileTestResult()
			application, requestTransport, output, _ := newProfileTestApp(
				profileTestResponse(http.StatusOK, true, result, nil),
			)
			if err := application.dispatch(args); err != nil {
				t.Fatalf("%v failed: %v", args, err)
			}
			if len(requestTransport.requests) != 1 || requestTransport.requests[0].method != http.MethodGet {
				t.Fatalf("requests = %#v, want one GET", requestTransport.requests)
			}
			var got map[string]any
			if err := decodeJSON(output.Bytes(), &got); err != nil {
				t.Fatalf("JSON output = %q: %v", output.String(), err)
			}
			if !jsonEqual(got, result) {
				t.Fatalf("JSON output = %#v, want complete result %#v", got, result)
			}
			if _, ok := got["two_factor_authentication_enabled"]; !ok {
				t.Fatal("JSON output projected away a read-only profile field")
			}
			if _, wrapped := got["result"]; wrapped {
				t.Fatal("JSON output contains the API envelope instead of its result object")
			}
		})
	}
}

func TestProfileSetSendsOnlyAllowedFieldsAndPrintsUpdatedProfile(t *testing.T) {
	updated := profileTestResult()
	updated["first_name"] = "Klaus"
	updated["last_name"] = "Dudas"
	updated["country"] = "DK"
	updated["telephone"] = "+45 12 34 56 78"
	updated["zipcode"] = "2100"
	application, requestTransport, output, _ := newProfileTestApp(
		profileTestResponse(http.StatusOK, true, updated, nil),
	)
	args := []string{
		"profile", "set",
		"first_name=Klaus",
		"last_name=Dudas",
		"country=DK",
		"telephone=+45 12 34 56 78",
		"zipcode=2100",
	}
	if err := application.dispatch(args); err != nil {
		t.Fatalf("profile set failed: %v", err)
	}
	if len(requestTransport.requests) != 1 {
		t.Fatalf("requests = %#v, want one PATCH /user", requestTransport.requests)
	}
	gotRequest := requestTransport.requests[0]
	wantBody := map[string]any{
		"first_name": "Klaus",
		"last_name":  "Dudas",
		"country":    "DK",
		"telephone":  "+45 12 34 56 78",
		"zipcode":    "2100",
	}
	if gotRequest.method != http.MethodPatch || gotRequest.url != "https://api.example.test/user" || !jsonEqual(gotRequest.body, wantBody) {
		t.Fatalf("request = %#v, want PATCH /user with %#v", gotRequest, wantBody)
	}
	wantOutput := "Name: Klaus Dudas\n" +
		"Email: ada@example.com\n" +
		"Country: DK\n" +
		"Telephone: +45 12 34 56 78\n" +
		"Zipcode: 2100\n"
	if got := output.String(); got != wantOutput {
		t.Fatalf("profile set output:\n%s\nwant:\n%s", got, wantOutput)
	}
}

func TestProfileSetJSONWritesCompleteUpdatedResultObject(t *testing.T) {
	updated := profileTestResult()
	updated["first_name"] = "Klaus"
	application, requestTransport, output, _ := newProfileTestApp(
		profileTestResponse(http.StatusOK, true, updated, nil),
	)
	if err := application.dispatch([]string{"profile", "set", "--json", "first_name=Klaus"}); err != nil {
		t.Fatalf("profile set --json failed: %v", err)
	}
	if len(requestTransport.requests) != 1 || requestTransport.requests[0].method != http.MethodPatch {
		t.Fatalf("requests = %#v, want one PATCH", requestTransport.requests)
	}
	var got map[string]any
	if err := decodeJSON(output.Bytes(), &got); err != nil {
		t.Fatalf("JSON output = %q: %v", output.String(), err)
	}
	if !jsonEqual(got, updated) {
		t.Fatalf("JSON output = %#v, want complete result %#v", got, updated)
	}
}

func TestProfileSetUsesCharacterLimitsAndPreservesValuesVerbatim(t *testing.T) {
	unicodeName := strings.Repeat("界", 60)
	updated := profileTestResult()
	updated["first_name"] = unicodeName
	updated["last_name"] = "Lovelace=Byron"
	updated["telephone"] = ""
	application, requestTransport, output, _ := newProfileTestApp(
		profileTestResponse(http.StatusOK, true, updated, nil),
	)
	if err := application.dispatch([]string{
		"profile", "set", "--json",
		"first_name=" + unicodeName,
		"last_name=Lovelace=Byron",
		"telephone=",
	}); err != nil {
		t.Fatalf("profile set boundary values failed: %v", err)
	}
	if len(requestTransport.requests) != 1 {
		t.Fatalf("requests = %#v, want one PATCH", requestTransport.requests)
	}
	wantBody := map[string]any{
		"first_name": unicodeName,
		"last_name":  "Lovelace=Byron",
		"telephone":  "",
	}
	if got := requestTransport.requests[0]; got.method != http.MethodPatch || !jsonEqual(got.body, wantBody) {
		t.Fatalf("request = %#v, want verbatim payload %#v", got, wantBody)
	}
	var got map[string]any
	if err := decodeJSON(output.Bytes(), &got); err != nil {
		t.Fatalf("JSON output = %q: %v", output.String(), err)
	}
	if !jsonEqual(got, updated) {
		t.Fatalf("JSON output = %#v, want %#v", got, updated)
	}
}

func TestProfileSetRejectsInvalidUpdatesBeforeRequest(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantText string
	}{
		{name: "empty update", args: []string{"profile", "set"}, wantText: "at least one"},
		{name: "only option is empty update", args: []string{"profile", "set", "--json"}, wantText: "at least one"},
		{name: "missing equals", args: []string{"profile", "set", "first_name"}, wantText: "key=value"},
		{name: "empty key", args: []string{"profile", "set", "=Klaus"}, wantText: "key=value"},
		{name: "unknown field", args: []string{"profile", "set", "email=new@example.com"}, wantText: "email"},
		{name: "duplicate field", args: []string{"profile", "set", "first_name=Klaus", "first_name=Ada"}, wantText: "first_name"},
		{name: "first name too long", args: []string{"profile", "set", "first_name=" + strings.Repeat("x", 61)}, wantText: "60"},
		{name: "unicode first name too long", args: []string{"profile", "set", "first_name=" + strings.Repeat("界", 61)}, wantText: "60"},
		{name: "last name too long", args: []string{"profile", "set", "last_name=" + strings.Repeat("x", 61)}, wantText: "60"},
		{name: "country too long", args: []string{"profile", "set", "country=" + strings.Repeat("x", 31)}, wantText: "30"},
		{name: "telephone too long", args: []string{"profile", "set", "telephone=" + strings.Repeat("x", 21)}, wantText: "20"},
		{name: "zipcode too long", args: []string{"profile", "set", "zipcode=" + strings.Repeat("x", 21)}, wantText: "20"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, requestTransport, output, _ := newProfileTestApp(
				profileTestResponse(http.StatusOK, true, profileTestResult(), nil),
			)
			err := application.dispatch(test.args)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(test.wantText)) {
				t.Fatalf("error = %v, want %q", err, test.wantText)
			}
			if len(requestTransport.requests) != 0 {
				t.Fatalf("invalid update made request(s): %#v", requestTransport.requests)
			}
			if output.Len() != 0 {
				t.Fatalf("invalid update stdout = %q, want empty", output.String())
			}
		})
	}
}

func TestProfileRejectsUnknownCommandsAndGetOptionsBeforeRequest(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantText string
	}{
		{name: "unknown subcommand", args: []string{"profile", "remove"}, wantText: "remove"},
		{name: "unknown get option", args: []string{"profile", "get", "--bogus"}, wantText: "--bogus"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, requestTransport, output, _ := newProfileTestApp(
				profileTestResponse(http.StatusOK, true, profileTestResult(), nil),
			)
			err := application.dispatch(test.args)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(test.wantText)) {
				t.Fatalf("error = %v, want %q", err, test.wantText)
			}
			if len(requestTransport.requests) != 0 {
				t.Fatalf("invalid profile command made request(s): %#v", requestTransport.requests)
			}
			if output.Len() != 0 {
				t.Fatalf("invalid profile command stdout = %q, want empty", output.String())
			}
		})
	}
}

func TestProfileCommandsReturnCloudflareAPIErrorsVerbatim(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		method string
	}{
		{name: "get", args: []string{"profile"}, method: http.MethodGet},
		{name: "set", args: []string{"profile", "set", "first_name=Klaus"}, method: http.MethodPatch},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reply := profileTestResponse(http.StatusForbidden, false, nil, []any{
				map[string]any{"code": 10000, "message": "Authentication error"},
			})
			application, requestTransport, output, _ := newProfileTestApp(reply)
			err := application.dispatch(test.args)
			want := "Cloudflare API request failed: HTTP 403 (" + test.method + " https://api.example.test/user)\n" +
				"- [10000] Authentication error"
			if err == nil || err.Error() != want {
				t.Fatalf("error = %q, want %q", err, want)
			}
			controlled, ok := err.(*exitError)
			if !ok || controlled.code != 3 {
				t.Fatalf("error = %#v, want Cloudflare API exit code 3", err)
			}
			if len(requestTransport.requests) != 1 || requestTransport.requests[0].method != test.method {
				t.Fatalf("requests = %#v, want one %s", requestTransport.requests, test.method)
			}
			if output.Len() != 0 {
				t.Fatalf("API failure stdout = %q, want empty", output.String())
			}
		})
	}
}
