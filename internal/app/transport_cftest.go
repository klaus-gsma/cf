//go:build cftest

package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type cftestRequestKey struct{}

type mockCurlRoundTripper struct{}

func init() {
	if os.Getenv("CF_TEST_MOCK") == "" {
		return
	}
	newHTTPClient = func() *http.Client {
		return &http.Client{
			Transport: mockCurlRoundTripper{},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
}

func (mockCurlRoundTripper) prepareRequest(req *http.Request, input request) {
	*req = *req.WithContext(context.WithValue(req.Context(), cftestRequestKey{}, input))
}

func (mockCurlRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	mock := os.Getenv("CF_TEST_MOCK")
	if mock == "" {
		return nil, fmt.Errorf("CF_TEST_MOCK is required by the cftest transport")
	}
	temporaryDirectory, err := os.MkdirTemp("", "cf-cftest-http-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temporaryDirectory)

	headerPath := filepath.Join(temporaryDirectory, "headers")
	bodyPath := filepath.Join(temporaryDirectory, "body")
	args := []string{
		"-sS", "--compressed",
		"--request", req.Method,
		"--dump-header", headerPath,
		"--output", bodyPath,
		"--write-out", "%{http_code}",
	}
	headerNames := make([]string, 0, len(req.Header))
	for name := range req.Header {
		headerNames = append(headerNames, name)
	}
	sort.Strings(headerNames)
	for _, name := range headerNames {
		for _, value := range req.Header.Values(name) {
			args = append(args, "--header", name+": "+value)
		}
	}

	input, _ := req.Context().Value(cftestRequestKey{}).(request)
	if len(input.Forms) > 0 {
		for _, form := range input.Forms {
			args = append(args, "--form", form)
		}
		if req.Body != nil {
			_ = req.Body.Close()
		}
	} else if req.Body != nil && (input.Body != nil || input.BodyPath != "") {
		requestPath := filepath.Join(temporaryDirectory, "request")
		file, err := os.OpenFile(requestPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		_, copyErr := io.Copy(file, req.Body)
		closeErr := file.Close()
		_ = req.Body.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		args = append(args, "--data-binary", "@"+requestPath)
	}
	args = append(args, req.URL.String())

	command := exec.CommandContext(req.Context(), mock, args...)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		message := strings.TrimSpace(stderr.String())
		if message != "" {
			return nil, fmt.Errorf("mock curl: %w: %s", err, message)
		}
		return nil, fmt.Errorf("mock curl: %w", err)
	}
	statusCode, err := strconv.Atoi(strings.TrimSpace(stdout.String()))
	if err != nil {
		return nil, fmt.Errorf("invalid mock curl HTTP status %q", stdout.String())
	}
	rawHeaders, err := os.ReadFile(headerPath)
	if err != nil {
		return nil, err
	}
	body, err := os.ReadFile(bodyPath)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode:    statusCode,
		Status:        mockHTTPStatus(rawHeaders, statusCode),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        parseRawHeaders(rawHeaders),
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}, nil
}

func mockHTTPStatus(rawHeaders []byte, statusCode int) string {
	first, _, _ := strings.Cut(strings.ReplaceAll(string(rawHeaders), "\r\n", "\n"), "\n")
	if _, status, ok := strings.Cut(first, " "); ok && status != "" {
		return status
	}
	return fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode))
}
