package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const kvBulkTestNamespace = "0123456789abcdef0123456789abcdef"

type kvBulkAttempt struct {
	keys   []string
	result string
}

// Enforce every retry payload, including the absence of unexpected retries.
func newKVBulkTestApp(t *testing.T, attempts ...kvBulkAttempt) (*App, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	var out, stderr bytes.Buffer
	calls := 0
	t.Cleanup(func() {
		if calls != len(attempts) {
			t.Errorf("sent %d bulk requests, want %d", calls, len(attempts))
		}
	})
	client := &Client{
		base: "https://api.example.test", debug: func(string, ...any) {}, sleep: func(time.Duration) {},
		transport: transportFunc(func(_ context.Context, req request) (response, error) {
			if req.Method == http.MethodGet && strings.Contains(req.URL, "/keys?") {
				return response{Status: 200, Body: []byte(`{"success":true,"result":[{"name":"one"},{"name":"two"}]}`)}, nil
			}
			if req.Method != http.MethodPost || !strings.HasSuffix(req.URL, "/namespaces/"+kvBulkTestNamespace+"/bulk/delete") || calls >= len(attempts) {
				t.Fatalf("unexpected request %s %s with %s", req.Method, req.URL, req.Body)
			}
			want := attempts[calls]
			calls++
			var keys []string
			if err := decodeJSON(req.Body, &keys); err != nil || !slices.Equal(keys, want.keys) {
				t.Fatalf("attempt %d got %q, want %q (decode error %v)", calls, keys, want.keys, err)
			}
			return response{Status: 200, Body: []byte(`{"success":true,"result":` + want.result + `}`)}, nil
		}),
	}
	return &App{ctx: context.Background(), env: &Environment{values: map[string]string{"CF_ACCOUNT_ID": testAccountID}}, out: &out, err: &stderr, client: client}, &out, &stderr
}

func TestKVBulkIncompleteDeleteAndTruncateStopBeforeSuccess(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   []string
		result string
		want   string
	}{
		{"short count", []string{"delete", kvBulkTestNamespace, "*", "--yes"}, `{"successful_key_count":1}`, "Delete incomplete. Confirmed 1"},
		{"no counters", []string{"truncate", kvBulkTestNamespace, "--yes"}, `{}`, "Truncate incomplete. Confirmed 0"},
		{"no result", []string{"trunc", kvBulkTestNamespace, "--yes"}, `null`, "Truncate incomplete. Confirmed 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, out, stderr := newKVBulkTestApp(t, kvBulkAttempt{[]string{"one", "two"}, tc.result})
			if code := app.report(app.runKV(tc.args)); code == 0 || !strings.Contains(stderr.String(), tc.want) || !strings.Contains(stderr.String(), "uncertain") {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if strings.Contains(out.String(), "deleted ") || strings.Contains(out.String(), "truncated ") {
				t.Fatalf("reported success for a partial response: %s", out)
			}
		})
	}
}

func TestKVBulkRejectsUnreconciledResponsesWithoutRetry(t *testing.T) {
	for _, tc := range []struct {
		name      string
		result    string
		confirmed int
	}{
		{"negative", `{"successful_key_count":-1}`, 0},
		{"fraction", `{"successful_key_count":1.5}`, 0},
		{"wrong type", `{"successful_key_count":"2","unsuccessful_keys":[]}`, 0},
		{"excess", `{"successful_key_count":3}`, 0},
		{"short with empty list", `{"successful_key_count":1,"unsuccessful_keys":[]}`, 1},
		{"inconsistent total", `{"successful_key_count":2,"unsuccessful_keys":["one"]}`, 0},
		{"missing failure", `{"successful_key_count":0,"unsuccessful_keys":["one"]}`, 0},
		{"invalid list", `{"successful_key_count":2,"unsuccessful_keys":"one"}`, 0},
		{"not a key", `{"successful_key_count":1,"unsuccessful_keys":[23]}`, 0},
		{"unknown key", `{"successful_key_count":1,"unsuccessful_keys":["other"]}`, 0},
		{"duplicate key", `{"successful_key_count":0,"unsuccessful_keys":["one","one"]}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys := []string{"one", "two"}
			app, _, _ := newKVBulkTestApp(t, kvBulkAttempt{keys, tc.result})
			got, err := app.bulkDeleteKVChunk(testAccountID, kvBulkTestNamespace, keys, 3, kvBulkChunkSize, false)
			want := kvBulkChunkSize + tc.confirmed
			if got != want || err == nil || !strings.Contains(err.Error(), fmt.Sprintf("Confirmed %d", want)) {
				t.Fatalf("got %d, %v, want %d confirmed and an error", got, err, want)
			}
		})
	}
}

func TestKVBulkRetryOnlyUnsuccessfulKeysAndCountOnce(t *testing.T) {
	keys := []string{"one", "two", "three"}
	app, _, _ := newKVBulkTestApp(t,
		kvBulkAttempt{keys, `{"successful_key_count":1,"unsuccessful_keys":["two","three"]}`},
		kvBulkAttempt{[]string{"two", "three"}, `{"unsuccessful_keys":["three"]}`},
		kvBulkAttempt{[]string{"three"}, `{"successful_key_count":1}`},
	)
	if got, err := app.bulkDeleteKVChunk(testAccountID, kvBulkTestNamespace, keys, 2, 0, false); err != nil || got != 3 {
		t.Fatalf("got %d, %v, want 3 confirmed after two retries", got, err)
	}
}

func TestKVBulkRetryCannotResubmitAnAlreadyDeletedKey(t *testing.T) {
	keys := []string{"one", "two"}
	app, _, _ := newKVBulkTestApp(t,
		kvBulkAttempt{keys, `{"successful_key_count":1,"unsuccessful_keys":["two"]}`},
		kvBulkAttempt{[]string{"two"}, `{"successful_key_count":0,"unsuccessful_keys":["one"]}`},
	)
	got, err := app.bulkDeleteKVChunk(testAccountID, kvBulkTestNamespace, keys, 2, 0, false)
	if err == nil || !strings.Contains(err.Error(), "unrequested") || got != 1 {
		t.Fatalf("got %d, %v, want one confirmed and rejected retry list", got, err)
	}
}

func TestKVBulkNoRetriesReportsFailedKeysAndPartialProgress(t *testing.T) {
	keys := []string{"one", "two"}
	app, _, stderr := newKVBulkTestApp(t, kvBulkAttempt{keys, `{"unsuccessful_keys":["two"]}`})
	got, err := app.bulkDeleteKVChunk(testAccountID, kvBulkTestNamespace, keys, 0, 0, true)
	if got != 1 || err == nil || !strings.Contains(err.Error(), "Truncate incomplete after deleting 1") ||
		strings.Contains(err.Error(), "after retries") || stderr.String() != "two\n" {
		t.Fatalf("confirmed %d, err %v, stderr %q", got, err, stderr)
	}
}

func TestKVBulkDoesNotReplayUncertainDelete(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   []string
		status int
		err    error
	}{
		{"Delete", []string{"delete", kvBulkTestNamespace, "*", "--yes"}, 0, io.ErrUnexpectedEOF},
		{"Truncate", []string{"truncate", kvBulkTestNamespace, "--yes"}, http.StatusServiceUnavailable, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, out, stderr := newKVBulkTestApp(t,
				kvBulkAttempt{[]string{"one", "two"}, `{"unsuccessful_keys":["two"]}`},
				kvBulkAttempt{[]string{"two"}, `{"successful_key_count":1}`},
			)
			transport := app.client.transport
			app.client.transport = transportFunc(func(ctx context.Context, req request) (response, error) {
				resp, err := transport.Do(ctx, req)
				if req.Method == http.MethodPost && string(req.Body) == `["two"]` {
					// Simulate a committed delete whose success response never arrives.
					return response{Status: tc.status}, tc.err
				}
				return resp, err
			})
			if code := app.report(app.runKV(tc.args)); code == 0 ||
				!strings.Contains(stderr.String(), tc.name+" incomplete. Confirmed 1") ||
				!strings.Contains(stderr.String(), "uncertain") {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if strings.Contains(out.String(), "deleted ") || strings.Contains(out.String(), "truncated ") {
				t.Fatalf("reported success after losing a response: %s", out)
			}
		})
	}
}

func TestKVBulkRateLimitSharesRetryBudgetWithPartialFailures(t *testing.T) {
	for _, retries := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("retries=%d", retries), func(t *testing.T) {
			keys := []string{"one", "two"}
			attempts := []kvBulkAttempt{
				{keys, `{"unsuccessful_keys":["two"]}`},
				{[]string{"two"}, `{}`},
				{[]string{"two"}, `{"successful_key_count":1}`},
			}
			app, _, _ := newKVBulkTestApp(t, attempts[:retries+1]...)
			var waits []time.Duration
			app.client.sleep = func(d time.Duration) { waits = append(waits, d) }
			transport := app.client.transport
			app.client.transport = transportFunc(func(ctx context.Context, req request) (response, error) {
				resp, err := transport.Do(ctx, req)
				if len(waits) == 1 {
					return response{Status: http.StatusTooManyRequests, Headers: http.Header{"Retry-After": {"7"}}}, nil
				}
				return resp, err
			})
			got, err := app.bulkDeleteKVChunk(testAccountID, kvBulkTestNamespace, keys, retries, 0, false)
			if retries == 2 {
				if got != 2 || err != nil {
					t.Fatalf("got %d, %v, want 2 confirmed", got, err)
				}
			} else if got != 1 || err == nil || (retries == 1 && !strings.Contains(err.Error(), "HTTP 429")) {
				t.Fatalf("got %d, %v, want 1 confirmed and retry exhaustion", got, err)
			}
			if want := []time.Duration{initialAPIRetryWait, 7 * time.Second}[:retries]; !slices.Equal(waits, want) {
				t.Fatalf("waits %v, want %v", waits, want)
			}
		})
	}
}
