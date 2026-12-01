package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeTransportSupportsCloudflareMultipartModifiers(t *testing.T) {
	directory := t.TempDir()
	scriptPath := filepath.Join(directory, "source.js")
	if err := os.WriteFile(scriptPath, []byte("export default {}"), 0o600); err != nil {
		t.Fatal(err)
	}
	contentsPath := filepath.Join(directory, "contents.txt")
	if err := os.WriteFile(contentsPath, []byte("plain contents"), 0o600); err != nil {
		t.Fatal(err)
	}

	type observedPart struct {
		filename    string
		contentType string
		body        string
	}
	observed := make(map[string]observedPart)
	contentTypeCount := 0
	contentLength := int64(0)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contentTypeCount = len(r.Header.Values("Content-Type"))
		contentLength = r.ContentLength
		mediaType, parameters, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "multipart/form-data" {
			t.Errorf("Content-Type = %q, parameters = %v, err = %v", mediaType, parameters, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reader := multipart.NewReader(r.Body, parameters["boundary"])
		for {
			part, err := reader.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Errorf("read multipart: %v", err)
				return
			}
			data, err := io.ReadAll(part)
			if err != nil {
				t.Errorf("read part: %v", err)
				return
			}
			observed[part.FormName()] = observedPart{
				filename:    part.FileName(),
				contentType: part.Header.Get("Content-Type"),
				body:        string(data),
			}
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"result":{}}`)
	}))
	defer server.Close()

	transport := nativeTransport{client: newHTTPClient()}
	result, err := transport.Do(context.Background(), request{
		Method: http.MethodPost,
		URL:    server.URL,
		Headers: []header{
			{Name: "Content-Type", Value: "multipart/form-data; boundary=wrong"},
		},
		Forms: []string{
			`metadata={"main_module":"worker.js"}`,
			"worker=@" + scriptPath + ";type=application/javascript+module;filename=worker.js",
			"contents=<" + contentsPath + ";type=text/plain",
		},
	})
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if result.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", result.Status)
	}
	if contentTypeCount != 1 {
		t.Fatalf("Content-Type value count = %d, want 1", contentTypeCount)
	}
	if contentLength != -1 {
		t.Fatalf("multipart Content-Length = %d, want streaming length -1", contentLength)
	}
	if got := observed["metadata"]; got.body != `{"main_module":"worker.js"}` || got.filename != "" {
		t.Errorf("metadata part = %#v", got)
	}
	if got := observed["worker"]; got != (observedPart{
		filename: "worker.js", contentType: "application/javascript+module", body: "export default {}",
	}) {
		t.Errorf("worker part = %#v", got)
	}
	if got := observed["contents"]; got != (observedPart{contentType: "text/plain", body: "plain contents"}) {
		t.Errorf("contents part = %#v", got)
	}
}

func TestNativeTransportStreamsRequestFileAndResponseSink(t *testing.T) {
	payload := bytes.Repeat([]byte("request-data-"), 128*1024)
	responseData := bytes.Repeat([]byte("response-data-"), 128*1024)
	requestPath := filepath.Join(t.TempDir(), "request.bin")
	if err := os.WriteFile(requestPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	wantRequestHash := sha256.Sum256(payload)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != int64(len(payload)) {
			t.Errorf("request Content-Length = %d, want %d", r.ContentLength, len(payload))
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, r.Body); err != nil {
			t.Errorf("read request: %v", err)
		}
		if !bytes.Equal(hash.Sum(nil), wantRequestHash[:]) {
			t.Error("request body hash mismatch")
		}
		w.Write(responseData)
	}))
	defer server.Close()

	responsePath := filepath.Join(t.TempDir(), "response.bin")
	result, err := (nativeTransport{client: newHTTPClient()}).Do(context.Background(), request{
		Method:   http.MethodPut,
		URL:      server.URL,
		BodyPath: requestPath,
		ResponseSink: func() (io.WriteCloser, error) {
			return os.OpenFile(responsePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		},
	})
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if result.Body != nil {
		t.Fatalf("buffered response has %d bytes, want nil", len(result.Body))
	}
	if result.BodySize != int64(len(responseData)) {
		t.Fatalf("response size = %d, want %d", result.BodySize, len(responseData))
	}
	data, err := os.ReadFile(responsePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, responseData) {
		t.Fatal("streamed response differs")
	}
}

func TestNewHTTPClientUsesBoundedTransportWithoutTotalTimeout(t *testing.T) {
	client := newHTTPClient()
	if client.Timeout != 0 {
		t.Fatalf("HTTP client timeout = %s, want no total timeout", client.Timeout)
	}
	if client.CheckRedirect == nil {
		t.Fatal("HTTP client has no redirect policy")
	}
	if err := client.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("redirect policy error = %v, want http.ErrUseLastResponse", err)
	}

	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("HTTP transport type = %T, want *http.Transport", client.Transport)
	}
	defaultTransport := http.DefaultTransport.(*http.Transport)
	if transport == defaultTransport {
		t.Fatal("HTTP client mutates the shared default transport instead of using a clone")
	}
	if transport.DialContext == nil {
		t.Fatal("HTTP transport has no bounded DialContext")
	}
	if got, want := newAPIDialer().Timeout, 10*time.Second; got != want {
		t.Errorf("dial timeout = %s, want %s", got, want)
	}
	if got, want := transport.TLSHandshakeTimeout, 10*time.Second; got != want {
		t.Errorf("TLS handshake timeout = %s, want %s", got, want)
	}
	if got, want := transport.ResponseHeaderTimeout, 30*time.Second; got != want {
		t.Errorf("response header timeout = %s, want %s", got, want)
	}
	if got, want := transport.ExpectContinueTimeout, time.Second; got != want {
		t.Errorf("Expect-Continue timeout = %s, want %s", got, want)
	}
	if got, want := transport.IdleConnTimeout, 90*time.Second; got != want {
		t.Errorf("idle connection timeout = %s, want %s", got, want)
	}
}

func TestNativeTransportResponseHeaderTimeoutDoesNotBoundStreamedBody(t *testing.T) {
	headersSent := make(chan struct{})
	releaseBody := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(headersSent)
		<-releaseBody
		io.WriteString(w, "stream complete")
	}))
	defer server.Close()

	client := newHTTPClient()
	transport := client.Transport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 20 * time.Millisecond
	client.Transport = transport

	type outcome struct {
		response response
		err      error
	}
	finished := make(chan outcome, 1)
	go func() {
		result, err := (nativeTransport{client: client}).Do(context.Background(), request{Method: http.MethodGet, URL: server.URL})
		finished <- outcome{response: result, err: err}
	}()

	select {
	case <-headersSent:
	case <-time.After(time.Second):
		close(releaseBody)
		t.Fatal("server did not send response headers")
	}
	// Keep the body open for several header-timeout intervals. The request
	// must remain live because the header timeout has already done its job.
	time.Sleep(75 * time.Millisecond)
	close(releaseBody)
	select {
	case outcome := <-finished:
		if outcome.err != nil {
			t.Fatalf("streamed request failed: %v", outcome.err)
		}
		if got, want := string(outcome.response.Body), "stream complete"; got != want {
			t.Fatalf("response body = %q, want %q", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("streamed request did not finish")
	}
}

func TestNativeTransportHasNoArbitraryTotalTimeoutAndHonorsContext(t *testing.T) {
	client := newHTTPClient()
	if client.Timeout != 0 {
		t.Fatalf("HTTP client timeout = %s, want no arbitrary total timeout", client.Timeout)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	_, err := (nativeTransport{client: client}).Do(ctx, request{Method: http.MethodGet, URL: server.URL})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("request error = %v, want context deadline exceeded", err)
	}
}

func TestNativeTransportIncludeCapturesInformationalAndFinalHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", "</early>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.Header().Set("X-Final", "yes")
		w.Header().Add("Set-Cookie", "one=1")
		w.Header().Add("Set-Cookie", "two=2")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "ok")
	}))
	defer server.Close()

	result, err := (nativeTransport{client: newHTTPClient()}).Do(context.Background(), request{Method: http.MethodGet, URL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	raw := string(result.RawHeaders)
	for _, expected := range []string{
		"HTTP/1.1 103 Early Hints\r\n",
		"Link: </early>; rel=preload\r\n",
		"HTTP/1.1 200 OK\r\n",
		"X-Final: yes\r\n",
		"Set-Cookie: one=1\r\n",
		"Set-Cookie: two=2\r\n",
	} {
		if !strings.Contains(raw, expected) {
			t.Errorf("raw headers missing %q:\n%s", expected, raw)
		}
	}
}

func TestClientTransportRetryMessageMatchesBash(t *testing.T) {
	attempts := 0
	var retryOutput bytes.Buffer
	client := &Client{
		transport: transportFunc(func(context.Context, request) (response, error) {
			attempts++
			if attempts == 1 {
				return response{}, errors.New("connection reset")
			}
			return response{Status: http.StatusOK, Headers: make(http.Header)}, nil
		}),
		debug:       func(string, ...any) {},
		sleep:       func(time.Duration) {},
		retryWriter: &retryOutput,
	}
	if _, err := client.do(context.Background(), request{Method: http.MethodGet, URL: "https://example.test"}, 1); err != nil {
		t.Fatal(err)
	}
	if got, want := retryOutput.String(), "API retry 1/1 after transport failure (sleep 1s)\n"; got != want {
		t.Fatalf("retry output = %q, want %q", got, want)
	}
}

func TestClientRetryWaitIsContextCancellable(t *testing.T) {
	attempts := 0
	firstAttemptFinished := make(chan struct{})
	client := &Client{
		transport: transportFunc(func(context.Context, request) (response, error) {
			attempts++
			if attempts == 1 {
				close(firstAttemptFinished)
			}
			return response{Status: http.StatusServiceUnavailable, Headers: make(http.Header)}, nil
		}),
		debug: func(string, ...any) {},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := client.do(ctx, request{Method: http.MethodGet, URL: "https://example.test"}, 1)
		finished <- err
	}()
	<-firstAttemptFinished
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("retry error = %v, want context cancellation", err)
		}
		if attempts != 1 {
			t.Fatalf("request attempts = %d, want no reattempt after cancellation", attempts)
		}
	case <-time.After(time.Second):
		t.Fatal("retry backoff did not stop after context cancellation")
	}
}

func TestClientClampsHugeRetryAfterWithoutOverflow(t *testing.T) {
	attempts := 0
	var waits []time.Duration
	client := &Client{
		transport: transportFunc(func(context.Context, request) (response, error) {
			attempts++
			if attempts == 1 {
				return response{
					Status:  http.StatusTooManyRequests,
					Headers: http.Header{"Retry-After": []string{"18446744073709551615"}},
				}, nil
			}
			return response{Status: http.StatusOK, Headers: make(http.Header)}, nil
		}),
		debug: func(string, ...any) {},
		sleep: func(delay time.Duration) {
			waits = append(waits, delay)
		},
	}
	if _, err := client.do(context.Background(), request{Method: http.MethodGet, URL: "https://example.test"}, 1); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 1 || waits[0] != maxAPIRetryWait {
		t.Fatalf("retry waits = %v, want [%s]", waits, maxAPIRetryWait)
	}
}

func TestClientCapsActualRetryCountAndExponentialWait(t *testing.T) {
	attempts := 0
	var waits []time.Duration
	client := &Client{
		transport: transportFunc(func(context.Context, request) (response, error) {
			attempts++
			return response{}, errors.New("connection reset")
		}),
		debug: func(string, ...any) {},
		sleep: func(delay time.Duration) {
			waits = append(waits, delay)
		},
	}
	if _, err := client.do(context.Background(), request{Method: http.MethodGet, URL: "https://example.test"}, maxAPIRetries+100); err == nil {
		t.Fatal("retrying request unexpectedly succeeded")
	}
	if got, want := attempts, maxAPIRetries+1; got != want {
		t.Fatalf("request attempts = %d, want %d", got, want)
	}
	if got, want := len(waits), maxAPIRetries; got != want {
		t.Fatalf("retry wait count = %d, want %d", got, want)
	}
	for index, wait := range waits {
		if wait > maxAPIRetryWait {
			t.Fatalf("retry wait %d = %s, exceeds %s", index, wait, maxAPIRetryWait)
		}
	}
	if got := waits[len(waits)-1]; got != maxAPIRetryWait {
		t.Fatalf("last retry wait = %s, want capped %s", got, maxAPIRetryWait)
	}
}

func TestRequestJSONRetriesUsesRequestedCount(t *testing.T) {
	attempts := 0
	client := &Client{
		transport: transportFunc(func(context.Context, request) (response, error) {
			attempts++
			if attempts == 1 {
				return response{Status: http.StatusServiceUnavailable, Headers: make(http.Header)}, nil
			}
			return response{
				Status: http.StatusOK, Headers: make(http.Header),
				Body: []byte(`{"success":true,"result":{"ok":true}}`),
			}, nil
		}),
		debug: func(string, ...any) {},
		sleep: func(time.Duration) {},
	}
	if _, err := client.requestJSONRetries(context.Background(), http.MethodGet, "https://example.test", nil, 1); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2", attempts)
	}
}

func TestPaginationInfoPrefersResultInfoCursor(t *testing.T) {
	cursor, _ := paginationInfo(map[string]any{
		"cursor": "root",
		"result_info": map[string]any{
			"cursor":  "direct",
			"cursors": map[string]any{"after": "nested"},
		},
	})
	if cursor != "direct" {
		t.Fatalf("cursor = %q, want result_info.cursor", cursor)
	}
}

func TestPrepareAPIBodySpoolsStdinAndKeepsFileBodiesOnDisk(t *testing.T) {
	app := &App{
		ctx: context.Background(),
		in:  strings.NewReader(`{"stdin":true}`),
		env: &Environment{values: map[string]string{}},
	}
	stdinOptions := apiOptions{method: http.MethodPost, endpoint: "/example", bodyKind: "json", bodyValue: "-"}
	if err := app.prepareAPIOptions(&stdinOptions); err != nil {
		t.Fatal(err)
	}
	if stdinOptions.body != nil || stdinOptions.bodyPath == "" || stdinOptions.bodyCleanup == nil {
		t.Fatalf("stdin body storage = bytes:%d path:%q cleanup:%v", len(stdinOptions.body), stdinOptions.bodyPath, stdinOptions.bodyCleanup != nil)
	}
	stdinPath := stdinOptions.bodyPath
	stdinOptions.bodyCleanup()
	if _, err := os.Stat(stdinPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stdin spool cleanup error = %v", err)
	}

	filePath := filepath.Join(t.TempDir(), "body.json")
	if err := os.WriteFile(filePath, []byte(`{"file":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fileOptions := apiOptions{method: http.MethodPost, endpoint: "/example", bodyKind: "json", bodyValue: "@" + filePath}
	if err := app.prepareAPIOptions(&fileOptions); err != nil {
		t.Fatal(err)
	}
	if fileOptions.body != nil || fileOptions.bodyPath != filePath || fileOptions.bodyCleanup != nil {
		t.Fatalf("file body storage = bytes:%d path:%q cleanup:%v", len(fileOptions.body), fileOptions.bodyPath, fileOptions.bodyCleanup != nil)
	}
}

func TestRunAPISingleStreamsOutputAtomically(t *testing.T) {
	responseData := bytes.Repeat([]byte("binary-response-"), 64*1024)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(responseData)
	}))
	defer server.Close()

	outputPath := filepath.Join(t.TempDir(), "download.bin")
	app := &App{
		ctx: context.Background(), out: io.Discard,
		client: &Client{
			transport: nativeTransport{client: newHTTPClient()},
			debug:     func(string, ...any) {}, sleep: func(time.Duration) {},
		},
	}
	if err := app.runAPISingle(apiOptions{method: http.MethodGet, endpoint: server.URL, output: outputPath}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != int64(len(responseData)) {
		t.Fatalf("output size = %d, want %d", info.Size(), len(responseData))
	}

	failedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"success":false,"errors":[{"message":"denied"}]}`)
	}))
	defer failedServer.Close()
	if err := os.WriteFile(outputPath, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = app.runAPISingle(apiOptions{method: http.MethodGet, endpoint: failedServer.URL, output: outputPath})
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("failed output request error = %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "keep me" {
		t.Fatalf("failed request replaced output with %q", data)
	}
}

func TestJSONOutputFailureScannerRequiresValidTopLevelFalse(t *testing.T) {
	for index, test := range []struct {
		input string
		want  bool
	}{
		{`{"success":false,"result":[{"success":true}]}`, true},
		{`{"success":true,"result":{"success":false}}`, false},
		{`{"success":false`, false},
		{`[false]`, false},
	} {
		t.Run(fmt.Sprintf("case_%d_want_%v", index, test.want), func(t *testing.T) {
			if got := jsonObjectHasFalseSuccess(strings.NewReader(test.input)); got != test.want {
				t.Fatalf("jsonObjectHasFalseSuccess(%q) = %v, want %v", test.input, got, test.want)
			}
		})
	}
}
