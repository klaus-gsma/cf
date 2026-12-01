package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const dnsBackupTestZoneID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type dnsBackupTestTransport struct {
	t          *testing.T
	exportBody string
	requests   []request
}

func (transport *dnsBackupTestTransport) Do(_ context.Context, input request) (response, error) {
	transport.requests = append(transport.requests, input)
	if input.Method != http.MethodGet {
		transport.t.Fatalf("dns backup method = %s, want GET", input.Method)
	}
	switch {
	case strings.Contains(input.URL, "/zones?"):
		body := fmt.Sprintf(`{"success":true,"errors":[],"messages":[],"result":[{"id":%q,"name":"example.com","status":"active"}],"result_info":{"page":1,"per_page":50,"total_pages":1}}`, dnsBackupTestZoneID)
		return response{Status: http.StatusOK, Body: []byte(body)}, nil
	case strings.HasSuffix(input.URL, "/zones/"+dnsBackupTestZoneID+"/dns_records/export"):
		if input.ResponseSink == nil {
			transport.t.Fatal("dns backup export did not provide a streaming response sink")
		}
		sink, err := input.ResponseSink()
		if err != nil {
			transport.t.Fatalf("open dns backup response sink: %v", err)
		}
		written, err := io.WriteString(sink, transport.exportBody)
		if err != nil {
			transport.t.Fatalf("write dns backup response sink: %v", err)
		}
		if err := sink.Close(); err != nil {
			transport.t.Fatalf("close dns backup response sink: %v", err)
		}
		return response{Status: http.StatusOK, BodySize: int64(written)}, nil
	default:
		transport.t.Fatalf("unexpected dns backup request: %s", input.URL)
		return response{}, nil
	}
}

func newDNSBackupTestApp(t *testing.T, export string) (*App, *dnsBackupTestTransport, *bytes.Buffer) {
	t.Helper()
	output := &bytes.Buffer{}
	transport := &dnsBackupTestTransport{t: t, exportBody: export}
	client := &Client{
		base:        "https://api.example.test/client/v4",
		transport:   transport,
		debug:       func(string, ...any) {},
		sleep:       func(time.Duration) {},
		retryWriter: io.Discard,
	}
	return &App{ctx: context.Background(), out: output, env: &Environment{}, client: client}, transport, output
}

func TestDNSBackupZoneWritesCloudflareExportVerbatim(t *testing.T) {
	exported := ";; native Cloudflare export\n$ORIGIN example.com.\nexample.com. 300 IN A 192.0.2.1 ; cf-proxied:true\n"
	application, transport, output := newDNSBackupTestApp(t, exported)

	if err := application.runDNS([]string{"backup", "example.com"}); err != nil {
		t.Fatalf("dns backup zone: %v", err)
	}
	if got := output.String(); got != exported {
		t.Fatalf("zone backup = %q, want native export %q", got, exported)
	}
	if len(transport.requests) != 2 || !strings.HasSuffix(transport.requests[1].URL, "/dns_records/export") {
		t.Fatalf("dns backup requests = %#v, want zone resolution then export", transport.requests)
	}
}

func TestDNSBackupHostWritesOnlyExactOwnerRecords(t *testing.T) {
	exported := strings.Join([]string{
		";; native Cloudflare export",
		"$ORIGIN example.com.",
		"$TTL 300",
		"@ IN A 192.0.2.1 ; cf-proxied:true",
		"www IN A 192.0.2.2 ; cf-proxied:false",
		"\tIN AAAA 2001:db8::2 ; cf-proxied:false",
		"api.www IN TXT \"descendant\"",
		"www IN MX 10 mail ; mail route",
		"www IN TXT \"hello\" \" world\" ; cf_tags=team:dns",
		"other IN TXT \"not selected\"",
		"",
	}, "\n")
	application, _, output := newDNSBackupTestApp(t, exported)

	if err := application.runDNS([]string{"backup", "WWW.EXAMPLE.COM."}); err != nil {
		t.Fatalf("dns backup host: %v", err)
	}
	want := strings.Join([]string{
		"$ORIGIN example.com.",
		"$TTL 300",
		"www IN A 192.0.2.2 ; cf-proxied:false",
		"www.example.com. IN AAAA 2001:db8::2 ; cf-proxied:false",
		"www IN MX 10 mail ; mail route",
		"www IN TXT \"hello\" \" world\" ; cf_tags=team:dns",
		"",
	}, "\n")
	if got := output.String(); got != want {
		t.Fatalf("host backup:\n%s\nwant:\n%s", got, want)
	}
	for _, excluded := range []string{"192.0.2.1", "descendant", "not selected"} {
		if strings.Contains(output.String(), excluded) {
			t.Fatalf("host backup includes excluded record content %q: %s", excluded, output.String())
		}
	}
}

func TestDNSBackupHostWithNoRecordsDoesNotWritePartialFile(t *testing.T) {
	application, _, output := newDNSBackupTestApp(t, "$ORIGIN example.com.\nwww IN A 192.0.2.1\n")

	err := application.runDNS([]string{"backup", "missing.example.com"})
	if err == nil || !strings.Contains(err.Error(), "No DNS records found for missing.example.com") {
		t.Fatalf("dns backup missing host error = %v", err)
	}
	if output.Len() != 0 {
		t.Fatalf("dns backup missing host wrote partial output: %q", output.String())
	}
}

func TestDNSBackupWritesExplicitFileWithoutStdout(t *testing.T) {
	exported := "$ORIGIN example.com.\nexample.com. 300 IN A 192.0.2.1\n"
	application, _, output := newDNSBackupTestApp(t, exported)
	path := filepath.Join(t.TempDir(), "dns", "..", "backup.zone")

	if err := application.runDNS([]string{"backup", "example.com", "--file", path}); err != nil {
		t.Fatalf("dns backup file: %v", err)
	}
	written, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("read dns backup file: %v", err)
	}
	if got := string(written); got != exported {
		t.Fatalf("file backup = %q, want %q", got, exported)
	}
	info, err := os.Stat(filepath.Clean(path))
	if err != nil {
		t.Fatalf("stat dns backup file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("new dns backup mode = %#o, want 0600", got)
	}
	if output.Len() != 0 {
		t.Fatalf("dns backup file also wrote stdout: %q", output.String())
	}
}

func TestDNSBackupFileFlagDefaultsToNormalizedSubjectName(t *testing.T) {
	options, err := parseDNSBackupOptions([]string{"WWW.EXAMPLE.COM.", "--file"})
	if err != nil {
		t.Fatalf("parse dns backup --file: %v", err)
	}
	if !options.file || options.filePath != "" {
		t.Fatalf("dns backup --file options = %#v, want default file mode", options)
	}
	if got := dnsBackupFilePath(options, options.subject); got != "www.example.com.zone" {
		t.Fatalf("default dns backup path = %q, want www.example.com.zone", got)
	}
}

func TestParseDNSBackupOptionsKeepsZoneOptional(t *testing.T) {
	options, err := parseDNSBackupOptions([]string{"www.example.com"})
	if err != nil {
		t.Fatalf("parse dns backup: %v", err)
	}
	if options.subject != "www.example.com" || options.zone != "" {
		t.Fatalf("dns backup options = %#v, want subject with inferred zone", options)
	}
	if options.file {
		t.Fatalf("dns backup without --file unexpectedly enabled file output: %#v", options)
	}
}
