package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type r2RoundTripFunc func(*http.Request) (*http.Response, error)

func (f r2RoundTripFunc) Do(request *http.Request) (*http.Response, error) {
	return f(request)
}

func r2CaptureResponse(request *http.Request, status int, headers http.Header, body string) *http.Response {
	if headers == nil {
		headers = make(http.Header)
	}
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     headers,
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    request,
	}
}

func TestR2HTTPClientRefusesRedirectsAndHasBoundedSetupTimeouts(t *testing.T) {
	var targetCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		targetCalls.Add(1)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	client := newR2HTTPClient()
	response, err := client.Get(source.URL)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusTemporaryRedirect || targetCalls.Load() != 0 {
		t.Fatalf("status=%d target calls=%d", response.StatusCode, targetCalls.Load())
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T", client.Transport)
	}
	if transport.DialContext == nil || transport.TLSHandshakeTimeout <= 0 || transport.ResponseHeaderTimeout <= 0 || transport.ExpectContinueTimeout <= 0 {
		t.Fatalf("R2 transport does not bound connection/header setup: %#v", transport)
	}
	if client.Timeout != 0 {
		t.Fatalf("overall timeout = %s; streaming transfers must not have a hard deadline", client.Timeout)
	}
}

func TestR2SDKPutUsesSigV4SessionCredentialsAndNoOverwrite(t *testing.T) {
	t.Setenv("CF_API_TOKEN", "rest-token-must-not-be-used")
	path := filepath.Join(t.TempDir(), "upload.bin")
	if err := os.WriteFile(path, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	var capturedURL *url.URL
	var capturedHeader http.Header
	var capturedBody []byte
	httpClient := r2RoundTripFunc(func(request *http.Request) (*http.Response, error) {
		capturedURL = request.URL
		capturedHeader = request.Header.Clone()
		var err error
		capturedBody, err = io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		return r2CaptureResponse(request, http.StatusOK, http.Header{"Etag": []string{`"etag"`}}, ""), nil
	})
	store, err := newR2SDKStore(r2ClientConfig{
		AccountID:   r2TestAccountID,
		Endpoint:    "https://" + r2TestAccountID + ".r2.cloudflarestorage.com",
		AccessKeyID: "ACCESS123", SecretAccessKey: "super-secret", SessionToken: "session-token",
		Retries: 0, httpClient: httpClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := store.PutObject(context.Background(), r2PutInput{
		Bucket: "bucket", Key: "folder/object.bin", Path: path, Size: int64(len("payload")),
		ContentType: "application/octet-stream", IfNoneMatch: "*",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.ETag != `"etag"` {
		t.Fatalf("etag = %q", result.ETag)
	}
	if capturedURL == nil || capturedURL.Scheme != "https" || capturedURL.Hostname() != r2TestAccountID+".r2.cloudflarestorage.com" || capturedURL.Path != "/bucket/folder/object.bin" {
		t.Fatalf("request URL = %v", capturedURL)
	}
	authorization := capturedHeader.Get("Authorization")
	if !strings.Contains(authorization, "Credential=ACCESS123/") || !strings.Contains(authorization, "/auto/s3/aws4_request") || strings.Contains(authorization, "Bearer") {
		t.Fatalf("authorization = %q", authorization)
	}
	if strings.Contains(authorization, "super-secret") {
		t.Fatalf("authorization exposed the secret: %q", authorization)
	}
	if strings.Contains(authorization, "rest-token-must-not-be-used") || strings.Contains(capturedHeader.Get("Authorization"), "Bearer") {
		t.Fatalf("R2 request used the REST API token: %q", authorization)
	}
	if capturedHeader.Get("X-Amz-Security-Token") != "session-token" {
		t.Fatalf("session token header = %q", capturedHeader.Get("X-Amz-Security-Token"))
	}
	if capturedHeader.Get("If-None-Match") != "*" {
		t.Fatalf("If-None-Match = %q", capturedHeader.Get("If-None-Match"))
	}
	if capturedHeader.Get("X-Amz-Checksum-Crc32") != "" {
		t.Fatalf("SDK added an optional R2 checksum: %q", capturedHeader.Get("X-Amz-Checksum-Crc32"))
	}
	if string(capturedBody) != "payload" {
		t.Fatalf("body = %q", capturedBody)
	}
}

func TestR2SDKPresignIsOfflineAndSignsSafetyHeaders(t *testing.T) {
	var networkCalls atomic.Int32
	httpClient := r2RoundTripFunc(func(request *http.Request) (*http.Response, error) {
		networkCalls.Add(1)
		return nil, errors.New("unexpected network call")
	})
	store, err := newR2SDKStore(r2ClientConfig{
		AccountID:   r2TestAccountID,
		Endpoint:    "https://" + r2TestAccountID + ".eu.r2.cloudflarestorage.com",
		AccessKeyID: "ACCESS123", SecretAccessKey: "super-secret", SessionToken: "session-token",
		Retries: 0, httpClient: httpClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := store.Presign(context.Background(), r2PresignInput{
		Operation: "put", Bucket: "bucket", Key: "object.txt", Expires: 60 * time.Second,
		ContentType: "text/plain", IfNoneMatch: "*",
	})
	if err != nil {
		t.Fatal(err)
	}
	if networkCalls.Load() != 0 {
		t.Fatalf("presigning made %d network call(s)", networkCalls.Load())
	}
	parsed, err := url.Parse(result.URL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	if query.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" || query.Get("X-Amz-Expires") != "60" || query.Get("X-Amz-Signature") == "" {
		t.Fatalf("presign query = %v", query)
	}
	if !strings.Contains(query.Get("X-Amz-Credential"), "/auto/s3/aws4_request") {
		t.Fatalf("credential scope = %q", query.Get("X-Amz-Credential"))
	}
	signedHeaders := strings.Split(query.Get("X-Amz-SignedHeaders"), ";")
	for _, required := range []string{"content-type", "host", "if-none-match"} {
		found := false
		for _, signed := range signedHeaders {
			if signed == required {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s is not covered by X-Amz-SignedHeaders=%q", required, query.Get("X-Amz-SignedHeaders"))
		}
	}
	if query.Get("X-Amz-Security-Token") != "session-token" {
		t.Fatalf("session token query = %q", query.Get("X-Amz-Security-Token"))
	}
	if strings.Contains(result.URL, "super-secret") {
		t.Fatal("presigned URL exposed the secret access key")
	}
	if result.Headers.Get("If-None-Match") != "*" || result.Headers.Get("Content-Type") != "text/plain" {
		t.Fatalf("signed headers = %#v", result.Headers)
	}
}

func TestR2SDKPresignCannotTriggerAWSSpecialBucketResolution(t *testing.T) {
	var networkCalls atomic.Int32
	httpClient := r2RoundTripFunc(func(request *http.Request) (*http.Response, error) {
		networkCalls.Add(1)
		return nil, fmt.Errorf("unexpected network call to %s", request.URL)
	})
	store, err := newR2SDKStore(r2ClientConfig{
		AccountID:   r2TestAccountID,
		Endpoint:    "https://" + r2TestAccountID + ".r2.cloudflarestorage.com",
		AccessKeyID: "ACCESS123", SecretAccessKey: "super-secret",
		Retries: 0, httpClient: httpClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, bucket := range []string{
		"demo--usw2-az1--x-s3",
		"demo--ol-s3",
		"demo-s3alias",
		"demo.mrap",
	} {
		_, err := store.Presign(context.Background(), r2PresignInput{
			Operation: "get", Bucket: bucket, Key: "object.txt", Expires: 60 * time.Second,
		})
		if err == nil {
			t.Fatalf("presign accepted AWS-special bucket %q", bucket)
		}
	}
	if networkCalls.Load() != 0 {
		t.Fatalf("presigning made %d network call(s)", networkCalls.Load())
	}
}

func TestR2SDKListObjectsV2PaginatesAndIncludesPrefixes(t *testing.T) {
	var calls int
	httpClient := r2RoundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.URL.Query().Get("list-type") != "2" || request.URL.Query().Get("prefix") != "photos/" {
			t.Fatalf("list query = %v", request.URL.Query())
		}
		body := `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>bucket</Name><Prefix>photos/</Prefix><KeyCount>2</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>
  <Contents><Key>photos/cat.jpg</Key><LastModified>2026-08-07T10:00:00.000Z</LastModified><ETag>&quot;etag&quot;</ETag><Size>42</Size><StorageClass>STANDARD</StorageClass></Contents>
  <CommonPrefixes><Prefix>photos/archive/</Prefix></CommonPrefixes>
</ListBucketResult>`
		return r2CaptureResponse(request, http.StatusOK, http.Header{"Content-Type": []string{"application/xml"}}, body), nil
	})
	store, err := newR2SDKStore(r2ClientConfig{
		Endpoint:    "https://" + r2TestAccountID + ".r2.cloudflarestorage.com",
		AccessKeyID: "id", SecretAccessKey: "secret", Retries: 0, httpClient: httpClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	var entries []r2ListEntry
	err = store.ListObjects(context.Background(), r2ListInput{Bucket: "bucket", Prefix: "photos/"}, func(entry r2ListEntry) error {
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(entries) != 2 || entries[0].Type != "prefix" || entries[1].Key != "photos/cat.jpg" || entries[1].Size != 42 {
		t.Fatalf("calls=%d entries=%#v", calls, entries)
	}
}

func TestR2SDKGetStreamsResponseBody(t *testing.T) {
	httpClient := r2RoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("Range") != "bytes=1-3" || request.Header.Get("If-Match") != `"etag"` {
			t.Fatalf("request headers = %#v", request.Header)
		}
		return r2CaptureResponse(request, http.StatusPartialContent, http.Header{
			"Content-Length": []string{"3"}, "Content-Type": []string{"application/octet-stream"}, "ETag": []string{`"etag"`},
		}, "abc"), nil
	})
	store, err := newR2SDKStore(r2ClientConfig{
		Endpoint:    "https://" + r2TestAccountID + ".r2.cloudflarestorage.com",
		AccessKeyID: "id", SecretAccessKey: "secret", Retries: 0, httpClient: httpClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := store.GetObject(context.Background(), r2ObjectInput{
		Bucket: "bucket", Key: "key", Range: "bytes=1-3", IfMatch: `"etag"`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer result.Body.Close()
	data, err := io.ReadAll(result.Body)
	if err != nil || !bytes.Equal(data, []byte("abc")) || result.Info.Size != 3 {
		t.Fatalf("data=%q info=%#v err=%v", data, result.Info, err)
	}
}

func r2ListingTestStore(t *testing.T, do r2RoundTripFunc) r2Store {
	t.Helper()
	store, err := newR2SDKStore(r2ClientConfig{
		Endpoint:    "https://" + r2TestAccountID + ".r2.cloudflarestorage.com",
		AccessKeyID: "id", SecretAccessKey: "secret", httpClient: do,
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestR2SDKListBucketsPagination(t *testing.T) {
	const token = "next+/=page"
	for _, tc := range []struct {
		name                              string
		xml, headers, legacy, omitEndFlag bool
	}{
		{name: "R2 XML", xml: true},
		{name: "R2 headers", headers: true},
		{name: "R2 XML and headers", xml: true, headers: true},
		{name: "R2 last page only echoes request", xml: true, omitEndFlag: true},
		{name: "S3 token", legacy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			store := r2ListingTestStore(t, func(req *http.Request) (*http.Response, error) {
				calls++
				first := calls == 1
				supplied := req.URL.Query().Get("continuation-token")
				if calls > 2 || first && supplied != "" || !first && supplied != token {
					t.Fatalf("unexpected request %d with query %v", calls, req.URL.Query())
				}
				headers := make(http.Header)
				fields := ""
				if tc.legacy {
					if first {
						fields = "<ContinuationToken>" + token + "</ContinuationToken>"
					}
				} else {
					if !first {
						fields += "<ContinuationToken>" + supplied + "</ContinuationToken>"
					}
					if tc.xml && (first || !tc.omitEndFlag) {
						fields += fmt.Sprintf("<IsTruncated>%t</IsTruncated>", first)
						if first {
							fields += "<NextContinuationToken>" + token + "</NextContinuationToken>"
						}
					}
					if tc.headers {
						headers.Set("cf-is-truncated", fmt.Sprint(first))
						if first {
							headers.Set("cf-next-continuation-token", token)
						}
					}
				}
				body := fmt.Sprintf(`<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Buckets><Bucket><Name>bucket-%d</Name><CreationDate>2026-08-07T10:00:00.000Z</CreationDate></Bucket></Buckets>%s</ListAllMyBucketsResult>`, calls, fields)
				return r2CaptureResponse(req, http.StatusOK, headers, body), nil
			})
			var items []r2BucketInfo
			err := store.ListBuckets(context.Background(), func(bucket r2BucketInfo) error {
				items = append(items, bucket)
				return nil
			})
			if err != nil || calls != 2 || len(items) != 2 || items[0].Name != "bucket-1" || items[1].Name != "bucket-2" || items[1].CreatedAt != "2026-08-07T10:00:00Z" {
				t.Fatalf("calls=%d buckets=%v err=%v", calls, items, err)
			}
		})
	}
}

func TestR2SDKListBucketsRejectsBrokenContinuation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fields  string
		headers http.Header
	}{
		{"missing next token", "<IsTruncated>true</IsTruncated>", nil},
		{"invalid flag", "", http.Header{"Cf-Is-Truncated": {"broken"}}},
		{"blank token", "<IsTruncated>true</IsTruncated><NextContinuationToken>   </NextContinuationToken>", nil},
		{"contradictory flag", "<IsTruncated>false</IsTruncated>", http.Header{"Cf-Next-Continuation-Token": {"next"}}},
		{"conflicting token", "<NextContinuationToken>next</NextContinuationToken>", http.Header{"Cf-Next-Continuation-Token": {"other"}}},
		{"wrong echoed token", "<ContinuationToken>other</ContinuationToken>", http.Header{"cf-is-truncated": {"false"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			store := r2ListingTestStore(t, func(req *http.Request) (*http.Response, error) {
				calls++
				if calls > 1 {
					t.Fatalf("unexpected request %d", calls)
				}
				return r2CaptureResponse(req, http.StatusOK, tc.headers, "<ListAllMyBucketsResult>"+tc.fields+"</ListAllMyBucketsResult>"), nil
			})
			err := store.ListBuckets(context.Background(), func(r2BucketInfo) error { return nil })
			if err == nil || !strings.Contains(err.Error(), "continuation") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestR2SDKListBucketsRejectsContinuationCycle(t *testing.T) {
	tokens := []string{"first", "second", "first"}
	calls, visited := 0, 0
	store := r2ListingTestStore(t, func(req *http.Request) (*http.Response, error) {
		if calls >= len(tokens) {
			t.Fatal("followed a repeated continuation token")
		}
		fields := "<IsTruncated>true</IsTruncated><NextContinuationToken>" + tokens[calls] + "</NextContinuationToken>"
		calls++
		return r2CaptureResponse(req, http.StatusOK, nil, "<ListAllMyBucketsResult><Buckets><Bucket><Name>bucket</Name></Bucket></Buckets>"+fields+"</ListAllMyBucketsResult>"), nil
	})
	err := store.ListBuckets(context.Background(), func(r2BucketInfo) error {
		visited++
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "repeated") || calls != 3 || visited != 2 {
		t.Fatalf("calls=%d visited=%d err=%v", calls, visited, err)
	}
}

func TestR2SDKListObjectsStopsAtPageBoundary(t *testing.T) {
	for _, tc := range []struct{ kind, field string }{
		{"object", "<Contents><Key>photo.jpg</Key></Contents>"},
		{"prefix", "<CommonPrefixes><Prefix>photos/</Prefix></CommonPrefixes>"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			calls := 0
			store := r2ListingTestStore(t, func(req *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || req.URL.Query().Get("max-keys") != "1" {
					t.Fatalf("unexpected request %d: %s", calls, req.URL)
				}
				return r2CaptureResponse(req, http.StatusOK, nil, "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>unused</NextContinuationToken>"+tc.field+"</ListBucketResult>"), nil
			})
			var entries []r2ListEntry
			err := store.ListObjects(context.Background(), r2ListInput{Bucket: "bucket", Delimiter: "/", Limit: 1}, func(item r2ListEntry) error {
				entries = append(entries, item)
				return nil
			})
			if err != nil || calls != 1 || len(entries) != 1 || entries[0].Type != tc.kind {
				t.Fatalf("calls=%d entries=%v err=%v", calls, entries, err)
			}
		})
	}
}

func TestR2SDKListObjectsFollowsContinuation(t *testing.T) {
	const token = "next+/=page"
	calls := 0
	store := r2ListingTestStore(t, func(req *http.Request) (*http.Response, error) {
		calls++
		supplied := req.URL.Query().Get("continuation-token")
		var fields string
		switch {
		case calls == 1 && supplied == "":
			fields = "<IsTruncated>true</IsTruncated><NextContinuationToken>" + token + "</NextContinuationToken><CommonPrefixes><Prefix>photos/</Prefix></CommonPrefixes>"
		case calls == 2 && supplied == token:
			fields = "<IsTruncated>false</IsTruncated><ContinuationToken>" + token + "</ContinuationToken><Contents><Key>file.txt</Key></Contents>"
		default:
			t.Fatalf("unexpected request %d: %s", calls, req.URL)
		}
		return r2CaptureResponse(req, http.StatusOK, nil, "<ListBucketResult>"+fields+"</ListBucketResult>"), nil
	})
	var entries []r2ListEntry
	err := store.ListObjects(context.Background(), r2ListInput{Bucket: "bucket", Delimiter: "/"}, func(item r2ListEntry) error {
		entries = append(entries, item)
		return nil
	})
	if err != nil || calls != 2 || len(entries) != 2 || entries[0].Prefix != "photos/" || entries[1].Key != "file.txt" {
		t.Fatalf("calls=%d entries=%v err=%v", calls, entries, err)
	}
}

func TestR2SDKListObjectsRejectsBrokenContinuation(t *testing.T) {
	const more = "<IsTruncated>true</IsTruncated>"
	const token = "<NextContinuationToken>again</NextContinuationToken>"
	const object = "<Contents><Key>photo.jpg</Key></Contents>"
	const prefix = "<CommonPrefixes><Prefix>photos/</Prefix></CommonPrefixes>"
	for _, tc := range []struct {
		name, entry string
		pages       []string
	}{
		{"missing token", object, []string{more}},
		{"blank token", prefix, []string{more + "<NextContinuationToken>   </NextContinuationToken>"}},
		{"repeated token", object, []string{more + token, more + token}},
		{"continuation cycle", prefix, []string{more + token, more + "<NextContinuationToken>other</NextContinuationToken>", more + token}},
		{"contradictory flag", object, []string{"<IsTruncated>false</IsTruncated>" + token}},
		{"missing flag with token", prefix, []string{token}},
		{"wrong echoed token", object, []string{more + token, "<ContinuationToken>wrong</ContinuationToken><IsTruncated>false</IsTruncated>"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, visited := 0, 0
			store := r2ListingTestStore(t, func(req *http.Request) (*http.Response, error) {
				if calls >= len(tc.pages) {
					t.Fatalf("unexpected request %d", calls+1)
				}
				fields := tc.pages[calls]
				calls++
				return r2CaptureResponse(req, http.StatusOK, nil, "<ListBucketResult>"+fields+tc.entry+"</ListBucketResult>"), nil
			})
			// The invalid page would reach the requested limit if visited.
			err := store.ListObjects(context.Background(), r2ListInput{Bucket: "bucket", Delimiter: "/", Limit: len(tc.pages)}, func(r2ListEntry) error {
				visited++
				return nil
			})
			if err == nil || !strings.Contains(err.Error(), "continuation") || calls != len(tc.pages) || visited != len(tc.pages)-1 {
				t.Fatalf("calls=%d visited=%d err=%v", calls, visited, err)
			}
		})
	}
}
