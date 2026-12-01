package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const r2TestAccountID = "0123456789abcdef0123456789abcdef"

type fakeR2Store struct {
	listBuckets  func(context.Context, func(r2BucketInfo) error) error
	listObjects  func(context.Context, r2ListInput, func(r2ListEntry) error) error
	headObject   func(context.Context, r2ObjectInput) (r2ObjectInfo, error)
	getObject    func(context.Context, r2ObjectInput) (r2GetResult, error)
	putObject    func(context.Context, r2PutInput) (r2PutResult, error)
	deleteObject func(context.Context, r2ObjectInput) error
	presign      func(context.Context, r2PresignInput) (r2PresignResult, error)
}

func (f *fakeR2Store) ListBuckets(ctx context.Context, visit func(r2BucketInfo) error) error {
	if f.listBuckets != nil {
		return f.listBuckets(ctx, visit)
	}
	return nil
}

func (f *fakeR2Store) ListObjects(ctx context.Context, input r2ListInput, visit func(r2ListEntry) error) error {
	if f.listObjects != nil {
		return f.listObjects(ctx, input, visit)
	}
	return nil
}

func (f *fakeR2Store) HeadObject(ctx context.Context, input r2ObjectInput) (r2ObjectInfo, error) {
	if f.headObject != nil {
		return f.headObject(ctx, input)
	}
	return r2ObjectInfo{}, nil
}

func (f *fakeR2Store) GetObject(ctx context.Context, input r2ObjectInput) (r2GetResult, error) {
	if f.getObject != nil {
		return f.getObject(ctx, input)
	}
	return r2GetResult{Body: io.NopCloser(bytes.NewReader(nil))}, nil
}

func (f *fakeR2Store) PutObject(ctx context.Context, input r2PutInput) (r2PutResult, error) {
	if f.putObject != nil {
		return f.putObject(ctx, input)
	}
	return r2PutResult{}, nil
}

func (f *fakeR2Store) DeleteObject(ctx context.Context, input r2ObjectInput) error {
	if f.deleteObject != nil {
		return f.deleteObject(ctx, input)
	}
	return nil
}

func (f *fakeR2Store) Presign(ctx context.Context, input r2PresignInput) (r2PresignResult, error) {
	if f.presign != nil {
		return f.presign(ctx, input)
	}
	return r2PresignResult{}, nil
}

func newR2TestApp(values map[string]string, input io.Reader, store r2Store) (*App, *bytes.Buffer, *bytes.Buffer, *int, *r2ClientConfig) {
	if values == nil {
		values = make(map[string]string)
	}
	if input == nil {
		input = strings.NewReader("")
	}
	out, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	factoryCalls := 0
	var captured r2ClientConfig
	application := &App{
		ctx: context.Background(), in: input, out: out, err: stderr,
		env: &Environment{values: values}, now: func() time.Time {
			return time.Date(2026, 8, 7, 12, 0, 0, 0, time.UTC)
		},
		r2Factory: func(config r2ClientConfig) (r2Store, error) {
			factoryCalls++
			captured = config
			return store, nil
		},
	}
	return application, out, stderr, &factoryCalls, &captured
}

func r2TestValues() map[string]string {
	return map[string]string{
		"CF_R2_ACCOUNT_ID":        r2TestAccountID,
		"CF_R2_ACCESS_KEY_ID":     "cf-access",
		"CF_R2_SECRET_ACCESS_KEY": "cf-secret",
	}
}

type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("stdin was read") }

var errR2TestWrite = errors.New("r2 test writer failed")

type failingR2Writer struct{}

func (failingR2Writer) Write([]byte) (int, error) { return 0, errR2TestWrite }

func TestRunR2DryRunDoesNotRequireValidRESTOrR2Credentials(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "missing.env")
	for key, value := range map[string]string{
		"CF_CONFIG_FILE":       configPath,
		"CF_API_TOKEN":         "malformed\nrest-token",
		"CLOUDFLARE_API_TOKEN": "",
		"CF_API_KEY":           "", "CLOUDFLARE_API_KEY": "",
		"CF_API_EMAIL": "", "CLOUDFLARE_EMAIL": "",
		"CF_R2_ACCOUNT_ID":    r2TestAccountID,
		"CF_R2_ACCESS_KEY_ID": "", "CF_R2_SECRET_ACCESS_KEY": "",
		"R2_ACCESS_KEY_ID": "", "R2_SECRET_ACCESS_KEY": "",
		"AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "",
	} {
		t.Setenv(key, value)
	}
	var out, stderr bytes.Buffer
	code := Run(context.Background(), []string{"r2", "put", "bucket", "key", "--stdin", "--dry-run"}, panicReader{}, &out, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%q", code, stderr.String())
	}
	if !strings.Contains(out.String(), "stdin (not read)") {
		t.Fatalf("dry-run output = %q", out.String())
	}
}

func TestR2DryRunsNeverConstructStoreOrReadStdin(t *testing.T) {
	values := map[string]string{"CF_R2_ACCOUNT_ID": r2TestAccountID, "CF_API_TOKEN": "rest-secret"}
	application, out, _, factoryCalls, _ := newR2TestApp(values, panicReader{}, &fakeR2Store{})
	if err := application.runR2([]string{"put", "bucket", "key", "--stdin", "--dry-run"}); err != nil {
		t.Fatalf("put dry-run failed: %v", err)
	}
	if *factoryCalls != 0 {
		t.Fatalf("put dry-run constructed store %d time(s)", *factoryCalls)
	}
	if strings.Contains(out.String(), "rest-secret") || strings.Contains(out.String(), "X-Amz-Signature") {
		t.Fatalf("put dry-run exposed a credential/signature: %q", out.String())
	}

	out.Reset()
	if err := application.runR2([]string{"delete", "bucket", "key", "--dry-run"}); err != nil {
		t.Fatalf("delete dry-run failed: %v", err)
	}
	if *factoryCalls != 0 {
		t.Fatalf("delete dry-run constructed store %d time(s)", *factoryCalls)
	}
}

func TestR2StdinUploadValidatesCredentialsBeforeReading(t *testing.T) {
	values := map[string]string{"CF_R2_ACCOUNT_ID": r2TestAccountID}
	application, _, _, factoryCalls, _ := newR2TestApp(values, panicReader{}, &fakeR2Store{})
	err := application.runR2([]string{"put", "bucket", "key", "--stdin"})
	if err == nil || !strings.Contains(err.Error(), "CF_R2_ACCESS_KEY_ID") {
		t.Fatalf("missing credential error = %v", err)
	}
	if *factoryCalls != 0 {
		t.Fatalf("missing credentials constructed store %d time(s)", *factoryCalls)
	}
}

func TestR2JSONDryRunStdinOmitsUnknownSize(t *testing.T) {
	values := map[string]string{"CF_R2_ACCOUNT_ID": r2TestAccountID}
	application, out, _, factoryCalls, _ := newR2TestApp(values, panicReader{}, &fakeR2Store{})
	if err := application.runR2([]string{"put", "bucket", "key", "--stdin", "--dry-run", "--json"}); err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if _, exists := result["size"]; exists {
		t.Fatalf("unknown stdin size was emitted: %#v", result)
	}
	if *factoryCalls != 0 {
		t.Fatal("dry run constructed an R2 store")
	}
}

func TestR2TextCommandsPropagateWriterFailures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "object.bin")
	if err := os.WriteFile(path, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := &fakeR2Store{presign: func(context.Context, r2PresignInput) (r2PresignResult, error) {
		return r2PresignResult{Method: http.MethodGet, URL: "https://example.invalid/presigned"}, nil
	}}
	commands := [][]string{
		{"put", "bucket", "key", "--file", path, "--dry-run"},
		{"put", "bucket", "key", "--file", path},
		{"delete", "bucket", "key", "--dry-run"},
		{"delete", "bucket", "key", "--yes"},
		{"presign", "get", "bucket", "key"},
	}
	for _, command := range commands {
		application, _, _, _, _ := newR2TestApp(r2TestValues(), nil, store)
		application.out = failingR2Writer{}
		if err := application.runR2(command); !errors.Is(err, errR2TestWrite) {
			t.Errorf("runR2(%v) error = %v, want writer failure", command, err)
		}
	}
}

func TestR2CredentialPrecedenceAndIsolation(t *testing.T) {
	environment := &Environment{values: map[string]string{
		"CF_API_TOKEN":        "must-not-be-used",
		"CF_R2_ACCESS_KEY_ID": "cf-id", "CF_R2_SECRET_ACCESS_KEY": "cf-secret", "CF_R2_SESSION_TOKEN": "cf-session",
		"R2_ACCESS_KEY_ID": "r2-id", "R2_SECRET_ACCESS_KEY": "r2-secret", "R2_SESSION_TOKEN": "r2-session",
		"AWS_ACCESS_KEY_ID": "aws-id", "AWS_SECRET_ACCESS_KEY": "aws-secret", "AWS_SESSION_TOKEN": "aws-session",
	}}
	credentials, err := r2CredentialsFromEnvironment(environment)
	if err != nil {
		t.Fatal(err)
	}
	if credentials.accessKeyID != "cf-id" || credentials.secretAccessKey != "cf-secret" || credentials.sessionToken != "cf-session" {
		t.Fatalf("CF_R2 credentials not selected: %#v", credentials)
	}
	delete(environment.values, "CF_R2_ACCESS_KEY_ID")
	delete(environment.values, "CF_R2_SECRET_ACCESS_KEY")
	delete(environment.values, "CF_R2_SESSION_TOKEN")
	credentials, err = r2CredentialsFromEnvironment(environment)
	if err != nil || credentials.accessKeyID != "r2-id" {
		t.Fatalf("R2 credentials = %#v, err=%v", credentials, err)
	}
	delete(environment.values, "R2_ACCESS_KEY_ID")
	delete(environment.values, "R2_SECRET_ACCESS_KEY")
	delete(environment.values, "R2_SESSION_TOKEN")
	credentials, err = r2CredentialsFromEnvironment(environment)
	if err != nil || credentials.accessKeyID != "aws-id" {
		t.Fatalf("AWS credentials = %#v, err=%v", credentials, err)
	}

	onlyREST := &Environment{values: map[string]string{"CF_API_TOKEN": "rest-only"}}
	if _, err := r2CredentialsFromEnvironment(onlyREST); err == nil || strings.Contains(err.Error(), "rest-only") {
		t.Fatalf("REST-only credential error = %v", err)
	}

	partialHighPriority := &Environment{values: map[string]string{
		"CF_R2_ACCESS_KEY_ID": "partial", "R2_ACCESS_KEY_ID": "complete", "R2_SECRET_ACCESS_KEY": "complete-secret",
	}}
	if _, err := r2CredentialsFromEnvironment(partialHighPriority); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("partial high-priority credentials error = %v", err)
	}
}

func TestR2AccountJurisdictionAndEndpointPrecedence(t *testing.T) {
	values := r2TestValues()
	values["R2_ACCOUNT_ID"] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	values["CF_ACCOUNT_ID"] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	values["CF_R2_JURISDICTION"] = "eu"
	values["R2_JURISDICTION"] = "fedramp"
	values["AWS_ENDPOINT_URL"] = "https://attacker.invalid"
	application, _, _, _, _ := newR2TestApp(values, nil, &fakeR2Store{})
	options, err := application.parseR2Options(nil)
	if err != nil {
		t.Fatal(err)
	}
	config, err := application.r2Configuration(options, false)
	if err != nil {
		t.Fatal(err)
	}
	if config.AccountID != r2TestAccountID || config.Jurisdiction != "eu" || config.Endpoint != "https://"+r2TestAccountID+".eu.r2.cloudflarestorage.com" {
		t.Fatalf("config = %#v", config)
	}
	for _, test := range []struct {
		jurisdiction string
		endpoint     string
	}{
		{"default", "https://" + r2TestAccountID + ".r2.cloudflarestorage.com"},
		{"eu", "https://" + r2TestAccountID + ".eu.r2.cloudflarestorage.com"},
		{"fedramp", "https://" + r2TestAccountID + ".fedramp.r2.cloudflarestorage.com"},
	} {
		config, err := application.r2Configuration(r2Options{account: r2TestAccountID, jurisdiction: test.jurisdiction}, false)
		if err != nil || config.Endpoint != test.endpoint {
			t.Fatalf("jurisdiction %q: config=%#v err=%v", test.jurisdiction, config, err)
		}
	}
	if _, err := application.r2Configuration(r2Options{account: "account-name"}, false); err == nil {
		t.Fatal("account name was accepted")
	}
	if _, err := application.r2Configuration(r2Options{account: r2TestAccountID, jurisdiction: "apac"}, false); err == nil {
		t.Fatal("invalid jurisdiction was accepted")
	}
}

func TestR2RetryCountIsBounded(t *testing.T) {
	values := r2TestValues()
	application, _, _, _, _ := newR2TestApp(values, nil, &fakeR2Store{})
	if _, err := application.parseR2Options([]string{"--retry", "21"}); err == nil || !strings.Contains(err.Error(), "must not exceed 20") {
		t.Fatalf("retry cap error = %v", err)
	}
	values["CF_R2_RETRIES"] = "999"
	if _, err := application.parseR2Options(nil); err == nil || !strings.Contains(err.Error(), "must not exceed 20") {
		t.Fatalf("environment retry cap error = %v", err)
	}
}

func TestR2PutDefaultsToNoOverwriteAndSupportsExplicitConditions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "object.bin")
	if err := os.WriteFile(path, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	var captured []r2PutInput
	store := &fakeR2Store{putObject: func(_ context.Context, input r2PutInput) (r2PutResult, error) {
		captured = append(captured, input)
		return r2PutResult{ETag: `"etag"`}, nil
	}}
	application, _, _, _, _ := newR2TestApp(r2TestValues(), nil, store)
	if err := application.runR2([]string{"put", "bucket", "key", "--file", path}); err != nil {
		t.Fatal(err)
	}
	if captured[0].IfNoneMatch != "*" || captured[0].IfMatch != "" {
		t.Fatalf("default condition = %#v", captured[0])
	}
	if err := application.runR2([]string{"put", "bucket", "key", "--file", path, "--overwrite"}); err != nil {
		t.Fatal(err)
	}
	if captured[1].IfNoneMatch != "" || captured[1].IfMatch != "" {
		t.Fatalf("overwrite condition = %#v", captured[1])
	}
	if err := application.runR2([]string{"put", "bucket", "key", "--file", path, "--if-match", `"old"`}); err != nil {
		t.Fatal(err)
	}
	if captured[2].IfNoneMatch != "" || captured[2].IfMatch != `"old"` {
		t.Fatalf("if-match condition = %#v", captured[2])
	}
}

func TestR2PresignPutDefaultsToNoOverwriteAndBoundsExpiry(t *testing.T) {
	var captured r2PresignInput
	store := &fakeR2Store{presign: func(_ context.Context, input r2PresignInput) (r2PresignResult, error) {
		captured = input
		return r2PresignResult{
			Method:  http.MethodPut,
			URL:     "https://bucket.example/key?X-Amz-Signature=intended-output",
			Headers: http.Header{"If-None-Match": []string{"*"}},
		}, nil
	}}
	application, out, _, factoryCalls, _ := newR2TestApp(r2TestValues(), nil, store)
	if err := application.runR2([]string{"presign", "put", "bucket", "key", "--expires", "604800"}); err != nil {
		t.Fatal(err)
	}
	if captured.IfNoneMatch != "*" || captured.Expires != 7*24*time.Hour {
		t.Fatalf("presign input = %#v", captured)
	}
	if !strings.Contains(out.String(), "X-Amz-Signature=intended-output") {
		t.Fatalf("presign URL not emitted: %q", out.String())
	}
	before := *factoryCalls
	if err := application.runR2([]string{"presign", "get", "bucket", "key", "--expires", "604801"}); err == nil {
		t.Fatal("overlong expiry accepted")
	}
	if *factoryCalls != before {
		t.Fatal("invalid expiry constructed a store")
	}
}

func TestR2ConditionalHeadersRejectControlsBeforeClientConstruction(t *testing.T) {
	tests := []struct {
		command []string
		want    string
	}{
		{[]string{"head", "bucket", "key", "--if-match", "bad\nvalue"}, "must not contain newlines"},
		{[]string{"head", "bucket", "key", "--if-none-match", "bad\rvalue"}, "must not contain newlines"},
		{[]string{"get", "bucket", "key", "--if-match", "bad\nvalue"}, "must not contain newlines"},
		{[]string{"get", "bucket", "key", "--if-none-match", "bad\rvalue"}, "must not contain newlines"},
		{[]string{"presign", "put", "bucket", "key", "--if-match", "bad\nvalue"}, "must not contain newlines"},
		{[]string{"presign", "put", "bucket", "key", "--if-match", "bad\x1bvalue"}, "must not contain control characters"},
	}
	for _, test := range tests {
		application, _, _, factoryCalls, _ := newR2TestApp(r2TestValues(), nil, &fakeR2Store{})
		err := application.runR2(test.command)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("runR2(%q) error = %v, want %q", test.command, err, test.want)
		}
		if *factoryCalls != 0 {
			t.Errorf("runR2(%q) constructed a store before rejecting the header", test.command)
		}
	}
}

func TestR2StdinSpoolIsPrivateAndRemoved(t *testing.T) {
	path, cleanup, err := spoolR2Input(strings.NewReader("secret bytes"))
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("spool mode = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "secret bytes" {
		t.Fatalf("spool data = %q, err=%v", data, err)
	}
	cleanup()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("spool still exists: %v", err)
	}

	var commandPath string
	store := &fakeR2Store{putObject: func(_ context.Context, input r2PutInput) (r2PutResult, error) {
		commandPath = input.Path
		data, err := os.ReadFile(input.Path)
		if err != nil || string(data) != "from stdin" {
			t.Fatalf("command spool data = %q, err=%v", data, err)
		}
		return r2PutResult{}, nil
	}}
	application, _, _, _, _ := newR2TestApp(r2TestValues(), strings.NewReader("from stdin"), store)
	if err := application.runR2([]string{"put", "bucket", "key", "--stdin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(commandPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("command spool still exists: %v", err)
	}
}

func TestR2StdinSpoolStopsAtLimitAndRemovesPartialFile(t *testing.T) {
	tempDirectory := t.TempDir()
	t.Setenv("TMPDIR", tempDirectory)

	path, cleanup, err := spoolR2InputWithLimit(strings.NewReader("123456"), 5)
	if err == nil || !strings.Contains(err.Error(), "limited to 5 bytes") {
		if cleanup != nil {
			cleanup()
		}
		t.Fatalf("oversized stdin error = %v", err)
	}
	if path != "" || cleanup != nil {
		t.Fatalf("oversized stdin returned path=%q cleanup=%v", path, cleanup != nil)
	}
	entries, readErr := os.ReadDir(tempDirectory)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("partial spool files remain: %v", entries)
	}
}

func TestR2PutRejectsObjectBeyondSinglePartLimitWithoutStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.bin")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxR2SingleUpload + 1); err != nil {
		file.Close()
		t.Skipf("filesystem does not support sparse file: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	application, _, _, factoryCalls, _ := newR2TestApp(r2TestValues(), nil, &fakeR2Store{})
	err = application.runR2([]string{"put", "bucket", "key", "--file", path})
	if err == nil || !strings.Contains(err.Error(), "single-part uploads") {
		t.Fatalf("large upload error = %v", err)
	}
	if *factoryCalls != 0 {
		t.Fatal("oversized upload constructed a store")
	}
}

func TestR2BucketValidationMatchesR2NamesAndRejectsAWSSpecialAliases(t *testing.T) {
	valid := []string{"abc", "bucket-123", strings.Repeat("a", 63)}
	for _, bucket := range valid {
		if err := validateR2Bucket(bucket); err != nil {
			t.Errorf("valid bucket %q rejected: %v", bucket, err)
		}
	}
	invalid := []string{
		"ab", strings.Repeat("a", 64), "-bucket", "bucket-", "Bucket", "buck_et", "buck.et",
		"demo-s3alias", "demo--ol-s3", "demo--usw2-az1--x-s3", "demo--table-s3",
	}
	for _, bucket := range invalid {
		if err := validateR2Bucket(bucket); err == nil {
			t.Errorf("invalid or AWS-special bucket %q accepted", bucket)
		}
	}
}

type failingReadCloser struct{ sent bool }

func (r *failingReadCloser) Read(buffer []byte) (int, error) {
	if !r.sent {
		r.sent = true
		return copy(buffer, "partial"), nil
	}
	return 0, errors.New("stream failed")
}
func (*failingReadCloser) Close() error { return nil }

func TestR2GetUsesAtomicOutput(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "object.bin")
	if err := os.WriteFile(destination, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := &fakeR2Store{getObject: func(context.Context, r2ObjectInput) (r2GetResult, error) {
		return r2GetResult{Body: &failingReadCloser{}}, nil
	}}
	application, _, _, _, _ := newR2TestApp(r2TestValues(), nil, store)
	err := application.runR2([]string{"get", "bucket", "key", "--output", destination})
	if err == nil || !strings.Contains(err.Error(), "stream failed") {
		t.Fatalf("download error = %v", err)
	}
	data, err := os.ReadFile(destination)
	if err != nil || string(data) != "original" {
		t.Fatalf("destination = %q, err=%v", data, err)
	}
	temporary, err := filepath.Glob(filepath.Join(directory, ".cf-output-*"))
	if err != nil || len(temporary) != 0 {
		t.Fatalf("temporary outputs = %v, err=%v", temporary, err)
	}

	store.getObject = func(context.Context, r2ObjectInput) (r2GetResult, error) {
		return r2GetResult{Body: io.NopCloser(strings.NewReader("replacement"))}, nil
	}
	if err := application.runR2([]string{"get", "bucket", "key", "--output", destination}); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(destination)
	if err != nil || string(data) != "replacement" {
		t.Fatalf("successful destination = %q, err=%v", data, err)
	}
}

func TestR2ListStreamsValidJSONThroughBoundedSpool(t *testing.T) {
	store := &fakeR2Store{listObjects: func(_ context.Context, input r2ListInput, visit func(r2ListEntry) error) error {
		if input.Bucket != "bucket" || input.Prefix != "images/" || input.Delimiter != "/" || input.StartAfter != "a" || input.Limit != 2 {
			t.Fatalf("list input = %#v", input)
		}
		if err := visit(r2ListEntry{Type: "prefix", Prefix: "images/icons/"}); err != nil {
			return err
		}
		return visit(r2ListEntry{Type: "object", Key: "images/logo.png", Size: 12})
	}}
	application, out, _, _, _ := newR2TestApp(r2TestValues(), nil, store)
	if err := application.runR2([]string{"list", "bucket", "--prefix", "images/", "--delimiter", "/", "--start-after", "a", "--limit", "2", "--json"}); err != nil {
		t.Fatal(err)
	}
	var decoded []map[string]any
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil || len(decoded) != 2 {
		t.Fatalf("JSON output = %q, decoded=%#v, err=%v", out.String(), decoded, err)
	}
}

func TestR2JSONSpoolIsSizeBoundedWithoutPartialOutput(t *testing.T) {
	var output bytes.Buffer
	err := writeR2JSONArrayWithLimit(&output, func(appendValue func(any) error) error {
		return appendValue(r2ListEntry{Type: "object", Key: strings.Repeat("x", 32)})
	}, "list objects", 16)
	if err == nil || !strings.Contains(err.Error(), "use text output or reduce the result set") {
		t.Fatalf("JSON spool limit error = %v", err)
	}
	if output.Len() != 0 {
		t.Fatalf("bounded JSON spool emitted partial output: %q", output.String())
	}
}
