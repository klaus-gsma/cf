package app

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type transportFunc func(context.Context, request) (response, error)

func (f transportFunc) Do(ctx context.Context, input request) (response, error) {
	return f(ctx, input)
}

func TestNativeTransportDoesNotFollowRedirects(t *testing.T) {
	var redirectedRequests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirectedRequests.Add(1)
	}))
	defer target.Close()

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer source.Close()

	result, err := newTransport(&Environment{values: map[string]string{}}).Do(context.Background(), request{
		Method: http.MethodGet,
		URL:    source.URL,
		Headers: []header{{
			Name:  "Authorization",
			Value: "Bearer secret",
		}},
	})
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if result.Status != http.StatusFound {
		t.Fatalf("status = %d, want %d", result.Status, http.StatusFound)
	}
	if got := redirectedRequests.Load(); got != 0 {
		t.Fatalf("redirect target received %d request(s), want 0", got)
	}
}

func TestClientRetryWriterIsInstanceScoped(t *testing.T) {
	newRetryingTransport := func() transport {
		attempt := 0
		return transportFunc(func(context.Context, request) (response, error) {
			attempt++
			if attempt == 1 {
				return response{
					Status:  http.StatusTooManyRequests,
					Headers: http.Header{"Retry-After": []string{"0"}},
				}, nil
			}
			return response{Status: http.StatusOK, Headers: make(http.Header)}, nil
		})
	}

	var firstOutput, secondOutput bytes.Buffer
	first := &Client{
		transport:   newRetryingTransport(),
		debug:       func(string, ...any) {},
		sleep:       func(time.Duration) {},
		retryWriter: &firstOutput,
	}
	second := &Client{
		transport:   newRetryingTransport(),
		debug:       func(string, ...any) {},
		sleep:       func(time.Duration) {},
		retryWriter: &secondOutput,
	}

	input := request{Method: http.MethodGet, URL: "https://api.cloudflare.com/client/v4/zones"}
	if _, err := first.do(context.Background(), input, 1); err != nil {
		t.Fatalf("first request failed: %v", err)
	}
	firstAfterOwnRequest := firstOutput.String()
	if firstAfterOwnRequest == "" {
		t.Fatal("first client did not emit a retry message")
	}
	if _, err := second.do(context.Background(), input, 1); err != nil {
		t.Fatalf("second request failed: %v", err)
	}
	if firstOutput.String() != firstAfterOwnRequest {
		t.Fatal("second client wrote to the first client's retry writer")
	}
	if secondOutput.String() == "" {
		t.Fatal("second client did not emit a retry message")
	}
}
