package app

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Drive the entire --paginate path, including URL construction and the
// guarantee that a later error does not publish partial output.
func runPaginationTest(t *testing.T, bodies []string, extra ...string) (string, []url.Values, error) {
	t.Helper()
	var queries []url.Values
	app, out := newCompletionTestApp(nil, transportFunc(func(_ context.Context, r request) (response, error) {
		u, err := url.Parse(r.URL)
		if err != nil || r.Method != http.MethodGet || u.Path != "/client/v4/items" || u.Query().Get("name") != "a b" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL)
		}
		if len(queries) >= len(bodies) {
			t.Fatalf("extra request for %s", r.URL)
		}
		body := bodies[len(queries)]
		queries = append(queries, u.Query())
		return response{Status: http.StatusOK, Body: []byte(body)}, nil
	}))
	err := app.runAPI(append([]string{"/items", "--paginate", "-q", "name=a b"}, extra...))
	return out.String(), queries, err
}

func TestAPIPaginationCountOnly(t *testing.T) {
	output, queries, err := runPaginationTest(t, []string{
		`{"result":[1,2],"result_info":{"page":1,"count":2,"per_page":2,"total_count":5}}`,
		`{"result":[3,4],"result_info":{"page":2,"count":2,"per_page":2,"total_count":5}}`,
		`{"result":[9007199254740993],"result_info":{"page":3,"count":1,"per_page":2,"total_count":5}}`,
	}, "--max-pages", "3")
	if err != nil || len(queries) != 3 || queries[0].Has("page") || queries[1].Get("page") != "2" || queries[2].Get("page") != "3" {
		t.Fatalf("queries=%v err=%v", queries, err)
	}
	result, err := decodeAny([]byte(output))
	if err != nil || string(compactJSON(result)) != "[1,2,3,4,9007199254740993]" {
		t.Fatalf("result=%s err=%v", output, err)
	}
}

func TestAPIPaginationCursorVariants(t *testing.T) {
	output, queries, err := runPaginationTest(t, []string{
		`{"result":[],"result_info":{"cursors":{"after":"a+b /?"}}}`,
		`{"result":[1],"cursor":"other"}`,
		`{"result":[2],"result_info":{"cursor":null}}`,
	})
	if err != nil || len(queries) != 3 || queries[1].Get("cursor") != "a+b /?" || queries[2].Get("cursor") != "other" || len(queries[2]["cursor"]) != 1 {
		t.Fatalf("queries=%v err=%v", queries, err)
	}
	result, err := decodeAny([]byte(output))
	if err != nil || string(compactJSON(result)) != "[1,2]" {
		t.Fatalf("result=%s err=%v", output, err)
	}
}

func TestAPIPaginationEmptyArray(t *testing.T) {
	for _, body := range []string{
		`{"result":[]}`,
		`{"result":[],"result_info":{"total_pages":0,"total_count":0,"count":0}}`,
		`{"result":[],"result_info":{"total_pages":1,"page":1}}`,
	} {
		output, _, err := runPaginationTest(t, []string{body})
		if err != nil || strings.TrimSpace(output) != "[]" {
			t.Fatalf("body=%s output=%q err=%v", body, output, err)
		}
	}
}

func TestAPIPaginationRejectsIncompleteResults(t *testing.T) {
	const first = `{"result":[1],"result_info":{"total_count":2,"per_page":1}}`
	const cursor = `{"result":[1],"result_info":{"cursor":"opaque-value"}}`
	for _, tc := range []struct {
		name   string
		bodies []string
	}{
		{"repeated cursor", []string{cursor, cursor}},
		{"cursor cycle", []string{cursor, `{"result":[2],"cursor":"different"}`, cursor}},
		{"malformed cursor", []string{cursor, `{"result":[2],"result_info":{"cursor":42}}`}},
		{"unfinished cursor", []string{`{"result":[1],"result_info":{"cursor":"next","total_count":3}}`, `{"result":[2]}`}},
		{"changed record total", []string{first, `{"result":[2],"result_info":{"total_count":3}}`}},
		{"changed page total", []string{`{"result":[1],"result_info":{"total_pages":2}}`, `{"result":[2],"result_info":{"total_pages":3}}`}},
		{"wrong page number", []string{first, `{"result":[2],"result_info":{"page":1}}`}},
		{"changed page size", []string{first, `{"result":[2],"result_info":{"per_page":2}}`}},
		{"wrong row count", []string{first, `{"result":[2],"result_info":{"count":2}}`}},
		{"no progress", []string{first, `{"result":[]}`}},
		{"conflicting totals", []string{`{"result":[1],"result_info":{"total_count":2,"total_pages":1}}`}},
		{"fractional total", []string{`{"result":[1],"result_info":{"total_pages":1.5}}`}},
		{"invalid result", []string{first, `{"result":null}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, queries, err := runPaginationTest(t, tc.bodies)
			if err == nil || strings.Contains(err.Error(), "opaque-value") || output != "" || len(queries) != len(tc.bodies) {
				t.Fatalf("output=%q queries=%v err=%v", output, queries, err)
			}
		})
	}
}

func TestAPIPaginationBoundsCountOnlyRequests(t *testing.T) {
	output, queries, err := runPaginationTest(t, []string{`{"result":[1],"result_info":{"total_count":2}}`}, "--max-pages=1")
	if err == nil || !strings.Contains(err.Error(), "--max-pages") || output != "" || len(queries) != 1 {
		t.Fatalf("output=%q queries=%v err=%v", output, queries, err)
	}
}
