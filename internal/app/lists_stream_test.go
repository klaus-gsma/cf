package app

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

type rulesListPage struct {
	items  []any
	cursor string
}

type rulesListStreamTransport struct {
	t     *testing.T
	pages []rulesListPage
	calls int
}

func (transport *rulesListStreamTransport) Do(_ context.Context, input request) (response, error) {
	transport.t.Helper()
	if input.Method != http.MethodGet || !strings.Contains(input.URL, "/rules/lists/list-id/items?per_page=500") {
		transport.t.Fatalf("unexpected Rules List item request: %s %s", input.Method, input.URL)
	}
	if transport.calls >= len(transport.pages) {
		transport.t.Fatalf("unexpected extra Rules List page request: %s", input.URL)
	}
	page := transport.pages[transport.calls]
	transport.calls++
	envelope := map[string]any{"success": true, "result": page.items}
	if page.cursor != "" {
		envelope["result_info"] = map[string]any{"cursors": map[string]any{"after": page.cursor}}
	}
	return response{Status: http.StatusOK, Headers: make(http.Header), Body: compactJSON(envelope)}, nil
}

func newRulesListStreamApp(t *testing.T, pages []rulesListPage, terminal bool) (*App, *bytes.Buffer) {
	t.Helper()
	output := &bytes.Buffer{}
	transport := &rulesListStreamTransport{t: t, pages: pages}
	return &App{
		ctx: context.Background(), out: output, terminal: terminal,
		client: &Client{
			base: "https://api.example.test/client/v4", transport: transport,
			debug: func(string, ...any) {}, sleep: func(time.Duration) {}, retryWriter: &bytes.Buffer{},
		},
	}, output
}

func TestRulesListItemsStreamsPagesIntoValidJSON(t *testing.T) {
	application, output := newRulesListStreamApp(t, []rulesListPage{
		{items: []any{map[string]any{"id": "first", "ip": "192.0.2.1"}}, cursor: "next"},
		{items: []any{map[string]any{"id": "second", "ip": "198.51.100.0/24"}}},
	}, false)
	if err := application.writeRulesListItems("account-id", "list-id", "", true); err != nil {
		t.Fatalf("stream Rules List JSON: %v", err)
	}
	value, err := decodeAny(output.Bytes())
	if err != nil {
		t.Fatalf("decode streamed Rules List JSON %q: %v", output.String(), err)
	}
	items, ok := value.([]any)
	if !ok || len(items) != 2 {
		t.Fatalf("streamed Rules List JSON = %#v, want two items", value)
	}
}

func TestRulesListItemsAllowsMoreThanOneThousandPages(t *testing.T) {
	const pageCount = 1001
	pages := make([]rulesListPage, pageCount)
	for index := range pages {
		pages[index].items = []any{map[string]any{"id": index}}
		if index+1 < len(pages) {
			pages[index].cursor = fmt.Sprintf("cursor-%d", index+1)
		}
	}
	application, output := newRulesListStreamApp(t, pages, false)
	if err := application.writeRulesListItems("account-id", "list-id", "", true); err != nil {
		t.Fatalf("stream %d Rules List pages: %v", pageCount, err)
	}
	value, err := decodeAny(output.Bytes())
	if err != nil {
		t.Fatalf("decode %d streamed Rules List pages: %v", pageCount, err)
	}
	items, ok := value.([]any)
	if !ok || len(items) != pageCount {
		t.Fatalf("streamed Rules List item count = %d, want %d", len(items), pageCount)
	}
}

func TestRulesListCursorCyclePublishesNoPartialOutput(t *testing.T) {
	application, output := newRulesListStreamApp(t, []rulesListPage{
		{items: []any{map[string]any{"id": "first", "ip": "192.0.2.1"}}, cursor: "next"},
		{items: []any{map[string]any{"id": "second", "ip": "192.0.2.2"}}, cursor: "next"},
	}, false)
	err := application.writeRulesListItems("account-id", "list-id", "", false)
	if err == nil || !strings.Contains(err.Error(), "repeated a Rules List pagination cursor") {
		t.Fatalf("cursor-cycle error = %v", err)
	}
	if output.Len() != 0 {
		t.Fatalf("cursor cycle published partial output: %q", output.String())
	}
}

func TestRulesListPayloadRejectsItemsBeyondCloudflareQuota(t *testing.T) {
	payload := make([]any, maxRulesListItems+1)
	if err := validateRulesListPayloadBounds(payload); err == nil || !strings.Contains(err.Error(), "1000000 supported list items") {
		t.Fatalf("over-quota payload error = %v", err)
	}
}
