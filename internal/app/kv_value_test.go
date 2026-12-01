package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestKVGetWritesSuccessfulValuesVerbatim(t *testing.T) {
	tests := []struct {
		name   string
		status int
		value  []byte
	}{
		{name: "binary with NUL", status: http.StatusOK, value: []byte{0x00, 0x89, 0xff, 'A', 0x00}},
		{name: "success envelope shaped value", status: http.StatusCreated, value: []byte(`{"success":true,"result":"not-an-envelope","errors":[],"messages":[]}`)},
		{name: "failure envelope shaped value", status: http.StatusPartialContent, value: []byte(`{"success":false,"result":null,"errors":[{"message":"stored data"}],"messages":[]}`)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			app := &App{
				ctx: context.Background(), out: &output, err: io.Discard,
				env: &Environment{values: map[string]string{}},
				client: &Client{
					base: "https://api.example.test",
					transport: transportFunc(func(_ context.Context, input request) (response, error) {
						if input.Method != http.MethodGet {
							t.Fatalf("request method = %q, want GET", input.Method)
						}
						return response{Status: test.status, Headers: make(http.Header), Body: append([]byte(nil), test.value...)}, nil
					}),
					debug: func(string, ...any) {}, sleep: func(time.Duration) {},
				},
			}
			if err := app.getKVValue(testAccountID, "fedcba9876543210fedcba9876543210", "value"); err != nil {
				t.Fatalf("getKVValue failed: %v", err)
			}
			if !bytes.Equal(output.Bytes(), test.value) {
				t.Fatalf("output = %v, want exact bytes %v", output.Bytes(), test.value)
			}
		})
	}
}

func TestWalkKVKeysRejectsRepeatedCursorBeforeCallerCanMutate(t *testing.T) {
	requests := 0
	mutations := 0
	app := &App{
		ctx: context.Background(), out: io.Discard, err: io.Discard,
		env: &Environment{values: map[string]string{}},
		client: &Client{
			base: "https://api.example.test",
			transport: transportFunc(func(_ context.Context, input request) (response, error) {
				if input.Method != http.MethodGet {
					mutations++
				}
				requests++
				return response{
					Status: http.StatusOK, Headers: make(http.Header),
					Body: compactJSON(map[string]any{
						"success":     true,
						"result":      []any{map[string]any{"name": "key"}},
						"result_info": map[string]any{"cursor": "stuck"},
					}),
				}, nil
			}),
			debug: func(string, ...any) {}, sleep: func(time.Duration) {},
		},
	}
	visited := 0
	_, err := app.walkKVKeys(testAccountID, "fedcba9876543210fedcba9876543210", "", 0, func(string) error {
		visited++
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "repeated Workers KV pagination cursor") {
		t.Fatalf("walkKVKeys error = %v, want repeated-cursor failure", err)
	}
	if requests != 2 || visited != 2 || mutations != 0 {
		t.Fatalf("requests=%d visited=%d mutations=%d, want 2, 2, 0", requests, visited, mutations)
	}
}

type fixedLengthKVReader struct {
	remaining int64
}

func (reader *fixedLengthKVReader) Read(buffer []byte) (int, error) {
	if reader.remaining == 0 {
		return 0, io.EOF
	}
	count := int64(len(buffer))
	if count > reader.remaining {
		count = reader.remaining
	}
	for index := range buffer[:int(count)] {
		buffer[index] = 'x'
	}
	reader.remaining -= count
	return int(count), nil
}

func TestKVSetRejectsOversizeValuesBeforeTransport(t *testing.T) {
	namespaceID := "fedcba9876543210fedcba9876543210"
	filePath := filepath.Join(t.TempDir(), "oversize-value")
	file, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxKVValueBytes + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	oversizeInline := strings.Repeat("x", int(maxKVValueBytes)+1)

	tests := []struct {
		name string
		args []string
		in   func() io.Reader
	}{
		{name: "inline", args: []string{namespaceID, "inline-key", oversizeInline}, in: func() io.Reader { return strings.NewReader("") }},
		{name: "inline metadata", args: []string{namespaceID, "inline-metadata-key", oversizeInline, "--metadata", `{"kind":"large"}`}, in: func() io.Reader { return strings.NewReader("") }},
		{name: "file with ttl", args: []string{"--file", filePath, "--ttl", "60", namespaceID, "file-key"}, in: func() io.Reader { return strings.NewReader("") }},
		{name: "stdin with metadata", args: []string{"--stdin", "--metadata", `{"kind":"large"}`, namespaceID, "stdin-key"}, in: func() io.Reader {
			return &fixedLengthKVReader{remaining: maxKVValueBytes + 1}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transportCalls := 0
			app := &App{
				ctx: context.Background(), in: test.in(), out: io.Discard, err: io.Discard,
				env: &Environment{values: map[string]string{"CF_ACCOUNT_ID": testAccountID}},
				client: &Client{
					base: "https://api.example.test",
					transport: transportFunc(func(context.Context, request) (response, error) {
						transportCalls++
						return response{}, nil
					}),
					debug: func(string, ...any) {}, sleep: func(time.Duration) {},
				},
			}
			err := app.runKVSet(test.args)
			if err == nil || !strings.Contains(err.Error(), "25 MiB") {
				t.Fatalf("runKVSet error = %v, want 25 MiB limit failure", err)
			}
			if transportCalls != 0 {
				t.Fatalf("transport calls = %d, want 0", transportCalls)
			}
		})
	}
}

func TestKVSetUsesBodyPathForTTLAndMultipartOnlyForMetadata(t *testing.T) {
	namespaceID := "fedcba9876543210fedcba9876543210"
	value := []byte{0x00, 0x89, 0xff, 'v'}
	filePath := filepath.Join(t.TempDir(), "value.bin")
	if err := os.WriteFile(filePath, value, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("ttl remains a raw streamed body", func(t *testing.T) {
		var snapshotPath string
		var output bytes.Buffer
		app := &App{
			ctx: context.Background(), in: strings.NewReader(""), out: &output, err: io.Discard,
			env: &Environment{values: map[string]string{"CF_ACCOUNT_ID": testAccountID}},
			client: &Client{
				base: "https://api.example.test",
				transport: transportFunc(func(_ context.Context, input request) (response, error) {
					if input.Method != http.MethodPut || !strings.HasSuffix(input.URL, "/values/file-key?expiration_ttl=60") {
						t.Fatalf("request = %s %s", input.Method, input.URL)
					}
					if input.Body != nil || input.BodyPath == "" || input.BodyPath == filePath || len(input.Forms) != 0 {
						t.Fatalf("request body = bytes:%d path:%q forms:%v", len(input.Body), input.BodyPath, input.Forms)
					}
					snapshotPath = input.BodyPath
					data, err := os.ReadFile(snapshotPath)
					if err != nil || !bytes.Equal(data, value) {
						t.Fatalf("request snapshot = %v, %v; want %v", data, err, value)
					}
					return response{Status: http.StatusOK, Headers: make(http.Header), Body: []byte(`{"success":true,"result":{}}`)}, nil
				}),
				debug: func(string, ...any) {}, sleep: func(time.Duration) {},
			},
		}
		if err := app.runKVSet([]string{"--file", filePath, "--ttl", "60", namespaceID, "file-key"}); err != nil {
			t.Fatalf("runKVSet failed: %v", err)
		}
		if output.String() != "set 'file-key'\n" {
			t.Fatalf("output = %q", output.String())
		}
		if snapshotPath == "" {
			t.Fatal("TTL write did not use a value snapshot")
		}
		if _, err := os.Stat(snapshotPath); !os.IsNotExist(err) {
			t.Fatalf("value snapshot still exists after request: %v", err)
		}
	})

	t.Run("expiration remains a raw inline body", func(t *testing.T) {
		var output bytes.Buffer
		app := &App{
			ctx: context.Background(), in: strings.NewReader(""), out: &output, err: io.Discard,
			env: &Environment{values: map[string]string{"CF_ACCOUNT_ID": testAccountID}},
			now: func() time.Time { return time.Unix(1_999_999_900, 0) },
			client: &Client{
				base: "https://api.example.test",
				transport: transportFunc(func(_ context.Context, input request) (response, error) {
					if input.Method != http.MethodPut || !strings.HasSuffix(input.URL, "/values/inline-expiring?expiration=2000000000") {
						t.Fatalf("request = %s %s", input.Method, input.URL)
					}
					if !bytes.Equal(input.Body, value) || input.BodyPath != "" || len(input.Forms) != 0 {
						t.Fatalf("request body = %v path:%q forms:%v", input.Body, input.BodyPath, input.Forms)
					}
					return response{Status: http.StatusOK, Headers: make(http.Header), Body: []byte(`{"success":true,"result":{}}`)}, nil
				}),
				debug: func(string, ...any) {}, sleep: func(time.Duration) {},
			},
		}
		if err := app.runKVSet([]string{namespaceID, "inline-expiring", string(value), "--expiration", "2000000000"}); err != nil {
			t.Fatalf("runKVSet failed: %v", err)
		}
		if output.String() != "set 'inline-expiring'\n" {
			t.Fatalf("output = %q", output.String())
		}
	})

	t.Run("metadata uses streaming multipart", func(t *testing.T) {
		var valuePath string
		var output bytes.Buffer
		app := &App{
			ctx: context.Background(), in: strings.NewReader(""), out: &output, err: io.Discard,
			env: &Environment{values: map[string]string{"CF_ACCOUNT_ID": testAccountID}},
			client: &Client{
				base: "https://api.example.test",
				transport: transportFunc(func(_ context.Context, input request) (response, error) {
					if input.Method != http.MethodPut || !strings.HasSuffix(input.URL, "/values/inline-key") || strings.Contains(input.URL, "/bulk") {
						t.Fatalf("request = %s %s", input.Method, input.URL)
					}
					if input.Body != nil || input.BodyPath != "" || len(input.Forms) != 2 {
						t.Fatalf("request body = bytes:%d path:%q forms:%v", len(input.Body), input.BodyPath, input.Forms)
					}
					valuePart, err := parseFormPart(input.Forms[0])
					if err != nil {
						t.Fatalf("parse value form: %v", err)
					}
					valuePath = valuePart.path
					data, err := os.ReadFile(valuePath)
					if err != nil || !bytes.Equal(data, value) {
						t.Fatalf("multipart value = %v, %v; want %v", data, err, value)
					}
					info, err := os.Stat(valuePath)
					if err != nil || info.Mode().Perm() != 0o600 {
						t.Fatalf("spool mode = %v, %v; want 0600", info, err)
					}
					metadataPart, err := parseFormPart(input.Forms[1])
					if err != nil || metadataPart.value != `{"kind":"binary"}` {
						t.Fatalf("metadata form = %#v, %v", metadataPart, err)
					}
					return response{Status: http.StatusOK, Headers: make(http.Header), Body: []byte(`{"success":true,"result":{}}`)}, nil
				}),
				debug: func(string, ...any) {}, sleep: func(time.Duration) {},
			},
		}
		if err := app.runKVSet([]string{namespaceID, "inline-key", string(value), "--metadata", `{"kind":"binary"}`}); err != nil {
			t.Fatalf("runKVSet failed: %v", err)
		}
		if output.String() != "set 'inline-key'\n" {
			t.Fatalf("output = %q", output.String())
		}
		if valuePath == "" {
			t.Fatal("metadata write did not use a value spool")
		}
		if _, err := os.Stat(valuePath); !os.IsNotExist(err) {
			t.Fatalf("value spool still exists after request: %v", err)
		}
	})
}

func TestKVSetSnapshotsAnnotatedFilesBeforeTransport(t *testing.T) {
	namespaceID := "fedcba9876543210fedcba9876543210"
	original := []byte("stable-value")
	tests := []struct {
		name      string
		flags     []string
		valuePath func(*testing.T, request) string
	}{
		{
			name:  "ttl",
			flags: []string{"--ttl", "60"},
			valuePath: func(t *testing.T, input request) string {
				t.Helper()
				if input.BodyPath == "" || len(input.Forms) != 0 {
					t.Fatalf("TTL request body = path:%q forms:%v, want raw file-backed snapshot", input.BodyPath, input.Forms)
				}
				return input.BodyPath
			},
		},
		{
			name:  "metadata",
			flags: []string{"--metadata", `{"kind":"stable"}`},
			valuePath: func(t *testing.T, input request) string {
				t.Helper()
				if input.BodyPath != "" || len(input.Forms) != 2 {
					t.Fatalf("metadata request body = path:%q forms:%v, want multipart snapshot", input.BodyPath, input.Forms)
				}
				part, err := parseFormPart(input.Forms[0])
				if err != nil {
					t.Fatalf("parse value form: %v", err)
				}
				return part.path
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sourcePath := filepath.Join(t.TempDir(), "mutable-value")
			if err := os.WriteFile(sourcePath, original, 0o600); err != nil {
				t.Fatal(err)
			}
			var snapshotPath string
			app := &App{
				ctx: context.Background(), in: strings.NewReader(""), out: io.Discard, err: io.Discard,
				env: &Environment{values: map[string]string{"CF_ACCOUNT_ID": testAccountID}},
				client: &Client{
					base: "https://api.example.test",
					transport: transportFunc(func(_ context.Context, input request) (response, error) {
						if input.Method != http.MethodPut {
							t.Fatalf("request method = %q, want PUT", input.Method)
						}
						snapshotPath = test.valuePath(t, input)
						if snapshotPath == sourcePath {
							t.Fatalf("request still references mutable source path %q", sourcePath)
						}
						if err := os.Truncate(sourcePath, maxKVValueBytes+1); err != nil {
							t.Fatalf("grow source after validation: %v", err)
						}
						data, err := os.ReadFile(snapshotPath)
						if err != nil || !bytes.Equal(data, original) {
							t.Fatalf("request snapshot = %q, %v; want original %q", data, err, original)
						}
						info, err := os.Stat(snapshotPath)
						if err != nil || info.Size() > maxKVValueBytes || info.Mode().Perm() != 0o600 {
							t.Fatalf("request snapshot info = %#v, %v; want private value within 25 MiB", info, err)
						}
						return response{Status: http.StatusOK, Headers: make(http.Header), Body: []byte(`{"success":true,"result":{}}`)}, nil
					}),
					debug: func(string, ...any) {}, sleep: func(time.Duration) {},
				},
			}
			args := []string{"--file", sourcePath, namespaceID, "file-key"}
			args = append(args, test.flags...)
			if err := app.runKVSet(args); err != nil {
				t.Fatalf("runKVSet failed: %v", err)
			}
			if snapshotPath == "" {
				t.Fatal("request did not expose a value snapshot")
			}
			if _, err := os.Stat(snapshotPath); !os.IsNotExist(err) {
				t.Fatalf("value snapshot still exists after request: %v", err)
			}
		})
	}
}

func TestConfiguredKVRetryCountRejectsAboveRuntimeLimit(t *testing.T) {
	accepted, err := configuredKVRetryCount(&Environment{values: map[string]string{
		"CF_KV_BULK_RETRIES": strconv.Itoa(maxAPIRetries),
	}})
	if err != nil || accepted != maxAPIRetries {
		t.Fatalf("configured max retry count = %d, %v; want %d", accepted, err, maxAPIRetries)
	}

	_, err = configuredKVRetryCount(&Environment{values: map[string]string{
		"CF_KV_BULK_RETRIES": strconv.Itoa(maxAPIRetries + 1),
	}})
	if err == nil || !strings.Contains(err.Error(), "cannot exceed 20") {
		t.Fatalf("configured over-limit retry error = %v, want runtime-cap failure", err)
	}
}

func TestKVBulkUnsuccessfulRetriesUseCappedWaits(t *testing.T) {
	var waits []time.Duration
	recordWait := func(delay time.Duration) { waits = append(waits, delay) }
	requests := 0
	app := &App{
		ctx: context.Background(), out: io.Discard, err: io.Discard, sleep: recordWait,
		client: &Client{
			base: "https://api.example.test",
			transport: transportFunc(func(context.Context, request) (response, error) {
				requests++
				return response{Status: http.StatusOK, Headers: make(http.Header), Body: []byte(
					`{"success":true,"result":{"successful_key_count":0,"unsuccessful_keys":["key"]}}`,
				)}, nil
			}),
			debug: func(string, ...any) {}, sleep: recordWait,
		},
	}
	_, err := app.bulkDeleteKVChunk(testAccountID, "fedcba9876543210fedcba9876543210", []string{"key"}, maxAPIRetries+100, 0, false)
	if err == nil || !strings.Contains(err.Error(), "even after retries") {
		t.Fatalf("bulkDeleteKVChunk error = %v, want exhausted unsuccessful-key failure", err)
	}
	if requests != maxAPIRetries+1 || len(waits) != maxAPIRetries {
		t.Fatalf("requests=%d waits=%d, want %d and %d", requests, len(waits), maxAPIRetries+1, maxAPIRetries)
	}
	for index, wait := range waits {
		if wait <= 0 || wait > maxAPIRetryWait {
			t.Fatalf("wait %d = %s, want (0, %s]", index, wait, maxAPIRetryWait)
		}
	}
	if waits[len(waits)-1] != maxAPIRetryWait {
		t.Fatalf("last wait = %s, want cap %s", waits[len(waits)-1], maxAPIRetryWait)
	}
}

func TestKVBulkUnsuccessfulRetryHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	requests := 0
	app := &App{
		ctx: ctx, out: io.Discard, err: io.Discard, sleep: func(time.Duration) {},
		client: &Client{
			base: "https://api.example.test",
			transport: transportFunc(func(context.Context, request) (response, error) {
				requests++
				cancel()
				return response{Status: http.StatusOK, Headers: make(http.Header), Body: []byte(
					`{"success":true,"result":{"successful_key_count":0,"unsuccessful_keys":["key"]}}`,
				)}, nil
			}),
			debug: func(string, ...any) {},
		},
	}
	_, err := app.bulkDeleteKVChunk(testAccountID, "fedcba9876543210fedcba9876543210", []string{"key"}, 3, 0, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("bulkDeleteKVChunk error = %v, want context cancellation", err)
	}
	if requests != 1 {
		t.Fatalf("requests after cancellation = %d, want 1", requests)
	}
}
