package app

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

type dnsPaginationPage struct {
	items []any
	info  any
}

func dnsPaginationTestApp(t *testing.T, pages []dnsPaginationPage) (*App, *int) {
	t.Helper()
	requests := 0
	client := &Client{
		base: "https://api.example.test",
		transport: transportFunc(func(_ context.Context, input request) (response, error) {
			parsed, err := url.Parse(input.URL)
			if err != nil {
				t.Fatalf("parse request URL: %v", err)
			}
			page, err := strconv.Atoi(parsed.Query().Get("page"))
			if err != nil || page < 1 || page > len(pages) {
				t.Fatalf("requested page = %q, fixtures = %d", parsed.Query().Get("page"), len(pages))
			}
			requests++
			fixture := pages[page-1]
			body := map[string]any{"success": true, "result": fixture.items}
			if fixture.info != nil {
				body["result_info"] = fixture.info
			}
			return response{Status: http.StatusOK, Headers: make(http.Header), Body: compactJSON(body)}, nil
		}),
		debug: func(string, ...any) {}, sleep: func(time.Duration) {},
	}
	return &App{ctx: context.Background(), client: client}, &requests
}

func dnsPaginationInfo(page int, total any) map[string]any {
	return map[string]any{"page": page, "per_page": dnsRecordsPerPage, "total_pages": total}
}

func dnsPaginationRecord(id string) map[string]any {
	return map[string]any{"id": id, "name": "www.example.com", "type": "A"}
}

func TestDNSRecordPaginationAcceptsStableBoundedPages(t *testing.T) {
	application, requests := dnsPaginationTestApp(t, []dnsPaginationPage{
		{items: []any{dnsPaginationRecord("one")}, info: dnsPaginationInfo(1, 2)},
		{items: []any{dnsPaginationRecord("two")}, info: dnsPaginationInfo(2, 2)},
	})
	records, err := application.fetchDNSRecordsByExactName(context.Background(), "zone-id", "www.example.com", "")
	if err != nil {
		t.Fatalf("fetch stable pages: %v", err)
	}
	if len(records) != 2 || *requests != 2 {
		t.Fatalf("records=%d requests=%d, want 2 and 2", len(records), *requests)
	}
}

func TestDNSRecordPaginationRejectsUnsafeMetadataAndResults(t *testing.T) {
	full := make([]any, dnsRecordsPerPage)
	for index := range full {
		full[index] = dnsPaginationRecord(fmt.Sprintf("full-%d", index))
	}
	overfull := make([]any, dnsRecordsPerPage+1)
	for index := range overfull {
		overfull[index] = dnsPaginationRecord(fmt.Sprintf("record-%d", index))
	}
	tests := []struct {
		name  string
		pages []dnsPaginationPage
		want  string
	}{
		{
			name: "moving total",
			pages: []dnsPaginationPage{
				{items: []any{dnsPaginationRecord("one")}, info: dnsPaginationInfo(1, 2)},
				{items: []any{dnsPaginationRecord("two")}, info: dnsPaginationInfo(2, 3)},
			},
			want: "changed DNS record pagination",
		},
		{name: "fractional total", pages: []dnsPaginationPage{{items: []any{}, info: dnsPaginationInfo(1, 1.5)}}, want: "invalid DNS record pagination"},
		{name: "over safety bound", pages: []dnsPaginationPage{{items: []any{}, info: dnsPaginationInfo(1, maxDNSRecordPages+1)}}, want: "invalid DNS record pagination"},
		{name: "wrong page", pages: []dnsPaginationPage{{items: []any{}, info: dnsPaginationInfo(2, 1)}}, want: "invalid DNS record pagination"},
		{name: "full page without metadata", pages: []dnsPaginationPage{{items: full}}, want: "invalid DNS record pagination"},
		{name: "full page without total", pages: []dnsPaginationPage{{items: full, info: map[string]any{"page": 1}}}, want: "invalid DNS record pagination"},
		{name: "early empty page", pages: []dnsPaginationPage{{items: []any{}, info: dnsPaginationInfo(1, 2)}}, want: "empty DNS record page"},
		{name: "overfull page", pages: []dnsPaginationPage{{items: overfull, info: dnsPaginationInfo(1, 1)}}, want: "more than the requested"},
		{name: "non-object item", pages: []dnsPaginationPage{{items: []any{"not-an-object"}, info: dnsPaginationInfo(1, 1)}}, want: "non-object DNS record"},
		{name: "incomplete item", pages: []dnsPaginationPage{{items: []any{map[string]any{"id": "missing-fields"}}, info: dnsPaginationInfo(1, 1)}}, want: "incomplete DNS record"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, _ := dnsPaginationTestApp(t, test.pages)
			_, err := application.fetchDNSRecords(context.Background(), "zone-id", "example.com", "")
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("pagination error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestDNSRecordPaginationFiltersUnexpectedRecords(t *testing.T) {
	application, _ := dnsPaginationTestApp(t, []dnsPaginationPage{{
		items: []any{
			dnsPaginationRecord("wanted"),
			map[string]any{"id": "sibling", "name": "other.example.com", "type": "A"},
			map[string]any{"id": "other-type", "name": "www.example.com", "type": "AAAA"},
		},
		info: dnsPaginationInfo(1, 1),
	}})
	records, err := application.fetchDNSRecords(context.Background(), "zone-id", "www.example.com", "A")
	if err != nil {
		t.Fatalf("fetch filtered DNS records: %v", err)
	}
	if len(records) != 1 || stringValue(records[0]["id"]) != "wanted" {
		t.Fatalf("filtered records = %#v, want one unique requested record", records)
	}
}

func TestDNSRecordPaginationRejectsDuplicateIDs(t *testing.T) {
	tests := []struct {
		name  string
		items []any
	}{
		{name: "identical", items: []any{dnsPaginationRecord("duplicate"), dnsPaginationRecord("duplicate")}},
		{name: "mixed name", items: []any{
			map[string]any{"id": "duplicate", "name": "other.example.com", "type": "A"},
			dnsPaginationRecord("duplicate"),
		}},
		{name: "mixed type", items: []any{
			map[string]any{"id": "duplicate", "name": "www.example.com", "type": "AAAA"},
			dnsPaginationRecord("duplicate"),
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, _ := dnsPaginationTestApp(t, []dnsPaginationPage{{
				items: test.items,
				info:  dnsPaginationInfo(1, 1),
			}})
			_, err := application.fetchDNSRecords(context.Background(), "zone-id", "www.example.com", "A")
			if err == nil || !strings.Contains(err.Error(), "repeated DNS record id") {
				t.Fatalf("duplicate pagination error = %v, want repeated-ID failure", err)
			}
		})
	}
}
