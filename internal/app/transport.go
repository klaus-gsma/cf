package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	apiDialTimeout           = 10 * time.Second
	apiTLSHandshakeTimeout   = 10 * time.Second
	apiResponseHeaderTimeout = 30 * time.Second
	apiExpectContinueTimeout = time.Second
	apiIdleConnTimeout       = 90 * time.Second
)

type header struct {
	Name  string
	Value string
}

type responseSink func() (io.WriteCloser, error)

type request struct {
	Method       string
	URL          string
	Headers      []header
	Body         []byte
	BodyPath     string
	Forms        []string
	ResponseSink responseSink
}

type response struct {
	Status     int
	Headers    http.Header
	RawHeaders []byte
	Body       []byte
	BodySize   int64
}

type transport interface {
	Do(context.Context, request) (response, error)
}

type nativeRequestPreparer interface {
	prepareRequest(*http.Request, request)
}

// newHTTPClient is a variable so the cftest build can replace only the network
// hop while continuing to exercise nativeTransport.Do.
var newHTTPClient = func() *http.Client {
	baseTransport := http.DefaultTransport.(*http.Transport)
	httpTransport := baseTransport.Clone()
	dialer := newAPIDialer()
	httpTransport.DialContext = dialer.DialContext
	httpTransport.TLSHandshakeTimeout = apiTLSHandshakeTimeout
	httpTransport.ResponseHeaderTimeout = apiResponseHeaderTimeout
	httpTransport.ExpectContinueTimeout = apiExpectContinueTimeout
	httpTransport.IdleConnTimeout = apiIdleConnTimeout

	return &http.Client{
		Transport: httpTransport,
		// ResponseHeaderTimeout bounds the exchange through receipt of response
		// headers. Leave the total timeout unset so callers can stream large
		// response bodies until their context is cancelled.
		Timeout: 0,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newAPIDialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   apiDialTimeout,
		KeepAlive: 30 * time.Second,
	}
}

func newTransport(_ *Environment) transport {
	return nativeTransport{client: newHTTPClient()}
}

type nativeTransport struct{ client *http.Client }

func (t nativeTransport) Do(ctx context.Context, input request) (response, error) {
	body, contentLength, contentType, closeBody, err := requestBody(input)
	if err != nil {
		return response{}, err
	}
	if closeBody != nil {
		defer closeBody.Close()
	}

	var informational bytes.Buffer
	requestContext := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		Got1xxResponse: func(code int, headers textproto.MIMEHeader) error {
			status := fmt.Sprintf("%d %s", code, http.StatusText(code))
			return appendRawHeaderBlock(&informational, "HTTP/1.1", status, http.Header(headers))
		},
	})
	req, err := http.NewRequestWithContext(requestContext, input.Method, input.URL, body)
	if err != nil {
		return response{}, err
	}
	if contentLength >= 0 {
		req.ContentLength = contentLength
	}
	for _, h := range input.Headers {
		req.Header.Add(h.Name, h.Value)
	}
	if contentType != "" {
		// The generated boundary must be the one advertised by the request.
		req.Header.Set("Content-Type", contentType)
	}
	if preparer, ok := t.client.Transport.(nativeRequestPreparer); ok {
		preparer.prepareRequest(req, input)
	}

	resp, err := t.client.Do(req)
	if err != nil {
		return response{}, err
	}
	defer resp.Body.Close()

	var raw bytes.Buffer
	raw.Write(informational.Bytes())
	if err := appendRawHeaderBlock(&raw, resp.Proto, resp.Status, resp.Header); err != nil {
		return response{}, err
	}

	result := response{
		Status:     resp.StatusCode,
		Headers:    resp.Header.Clone(),
		RawHeaders: raw.Bytes(),
	}
	if input.ResponseSink == nil {
		result.Body, err = io.ReadAll(resp.Body)
		result.BodySize = int64(len(result.Body))
		if err != nil {
			return response{}, err
		}
		return result, nil
	}

	sink, err := input.ResponseSink()
	if err != nil {
		return response{}, err
	}
	result.BodySize, err = io.Copy(sink, resp.Body)
	closeErr := sink.Close()
	if err != nil {
		return response{}, err
	}
	if closeErr != nil {
		return response{}, closeErr
	}
	return result, nil
}

func appendRawHeaderBlock(target *bytes.Buffer, proto, status string, headers http.Header) error {
	fmt.Fprintf(target, "%s %s\r\n", proto, status)
	if err := headers.Write(target); err != nil {
		return err
	}
	target.WriteString("\r\n")
	return nil
}

func requestBody(input request) (io.Reader, int64, string, io.Closer, error) {
	if len(input.Forms) > 0 {
		body, contentType, err := multipartRequestBody(input.Forms)
		return body, -1, contentType, body, err
	}
	if input.BodyPath != "" {
		file, err := os.Open(input.BodyPath)
		if err != nil {
			return nil, -1, "", nil, err
		}
		info, err := file.Stat()
		if err != nil {
			file.Close()
			return nil, -1, "", nil, err
		}
		if !info.Mode().IsRegular() {
			file.Close()
			return nil, -1, "", nil, fmt.Errorf("request body is not a regular file: %s", input.BodyPath)
		}
		return file, info.Size(), "", file, nil
	}
	if input.Body == nil {
		return nil, 0, "", nil, nil
	}
	return bytes.NewReader(input.Body), int64(len(input.Body)), "", nil, nil
}

type formPart struct {
	name        string
	value       string
	path        string
	filename    string
	contentType string
	file        bool
	attachment  bool
}

func multipartRequestBody(forms []string) (io.ReadCloser, string, error) {
	parts := make([]formPart, 0, len(forms))
	for _, item := range forms {
		part, err := parseFormPart(item)
		if err != nil {
			return nil, "", err
		}
		parts = append(parts, part)
	}

	reader, writer := io.Pipe()
	multipartWriter := multipart.NewWriter(writer)
	contentType := multipartWriter.FormDataContentType()
	go func() {
		err := writeMultipartParts(multipartWriter, parts)
		if closeErr := multipartWriter.Close(); err == nil {
			err = closeErr
		}
		writer.CloseWithError(err)
	}()
	return reader, contentType, nil
}

func parseFormPart(item string) (formPart, error) {
	name, raw, ok := strings.Cut(item, "=")
	if !ok || name == "" || strings.ContainsAny(name, "\r\n") {
		return formPart{}, fmt.Errorf("invalid form field %q", item)
	}
	part := formPart{name: name, value: raw}
	if raw == "" || (raw[0] != '@' && raw[0] != '<') {
		return part, nil
	}

	part.file = true
	part.attachment = raw[0] == '@'
	source, modifiers, err := splitFormSource(raw[1:])
	if err != nil || source == "" {
		return formPart{}, fmt.Errorf("invalid form file %q", item)
	}
	part.path = source
	if part.attachment {
		part.filename = filepath.Base(source)
	}
	for _, modifier := range modifiers {
		key, value, found := strings.Cut(modifier, "=")
		key = strings.TrimSpace(key)
		value = unquoteFormValue(strings.TrimSpace(value))
		if !found || key == "" || value == "" || strings.ContainsAny(value, "\r\n") {
			return formPart{}, fmt.Errorf("invalid form modifier %q", modifier)
		}
		switch strings.ToLower(key) {
		case "type":
			part.contentType = value
		case "filename":
			if !part.attachment {
				return formPart{}, fmt.Errorf("filename modifier requires @file in form field %q", item)
			}
			part.filename = value
		default:
			return formPart{}, fmt.Errorf("unsupported form modifier %q", key)
		}
	}
	if part.attachment && strings.ContainsAny(part.filename, "\r\n") {
		return formPart{}, fmt.Errorf("invalid form filename %q", part.filename)
	}
	return part, nil
}

func splitFormSource(raw string) (string, []string, error) {
	quoted := false
	escaped := false
	separator := -1
	for index, value := range raw {
		if escaped {
			escaped = false
			continue
		}
		if value == '\\' && quoted {
			escaped = true
			continue
		}
		if value == '"' {
			quoted = !quoted
			continue
		}
		if value == ';' && !quoted {
			separator = index
			break
		}
	}
	if quoted || escaped {
		return "", nil, fmt.Errorf("unterminated quoted form path")
	}
	source := raw
	var modifiers []string
	if separator >= 0 {
		source = raw[:separator]
		modifiers = strings.Split(raw[separator+1:], ";")
	}
	source = unquoteFormValue(strings.TrimSpace(source))
	return source, modifiers, nil
}

func unquoteFormValue(value string) string {
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
		value = strings.ReplaceAll(value, `\"`, `"`)
		value = strings.ReplaceAll(value, `\\`, `\`)
	}
	return value
}

func writeMultipartParts(writer *multipart.Writer, parts []formPart) error {
	for _, part := range parts {
		if !part.file {
			if err := writer.WriteField(part.name, part.value); err != nil {
				return err
			}
			continue
		}
		file, err := os.Open(part.path)
		if err != nil {
			return err
		}
		headers := make(textproto.MIMEHeader)
		parameters := map[string]string{"name": part.name}
		if part.attachment {
			parameters["filename"] = part.filename
		}
		headers.Set("Content-Disposition", mime.FormatMediaType("form-data", parameters))
		if part.contentType != "" {
			headers.Set("Content-Type", part.contentType)
		} else if part.attachment {
			headers.Set("Content-Type", "application/octet-stream")
		}
		multipartPart, createErr := writer.CreatePart(headers)
		if createErr == nil {
			_, createErr = io.Copy(multipartPart, file)
		}
		closeErr := file.Close()
		if createErr != nil {
			return createErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func parseRawHeaders(raw []byte) http.Header {
	result := make(http.Header)
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for _, line := range lines {
		name, value, ok := strings.Cut(line, ":")
		if ok {
			result.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		}
	}
	return result
}
