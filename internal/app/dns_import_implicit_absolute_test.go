package app

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestDNSImportWithoutZoneImpliesTrailingDots(t *testing.T) {
	input := strings.Join([]string{
		"kd.staging.example.com CNAME staging.example.com",
		"sm.staging.example.com CNAME staging.example.com",
		"cn.staging.example.com CNAME staging.example.com",
	}, "\n") + "\n"
	application, transport, output, _ := newDNSImportTestApp(t, nil, strings.NewReader(input))
	application.openPromptInput = func() (io.ReadCloser, error) {
		t.Fatal("dry-run import tried to open a prompt input")
		return nil, nil
	}

	if err := application.runDNSImport([]string{"-", "--dry-run"}); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 0 {
		t.Fatalf("dry-run POST count = %d, want 0; requests = %#v", got, transport.requests)
	}
	for _, name := range []string{"kd.staging.example.com", "sm.staging.example.com", "cn.staging.example.com"} {
		want := "create CNAME " + name + " -> staging.example.com"
		if !strings.Contains(output.String(), want) {
			t.Fatalf("dry-run output does not contain %q:\n%s", want, output.String())
		}
	}
}

func TestDNSImportZoneKeepsRelativeNameSemantics(t *testing.T) {
	input := strings.Join([]string{
		"kd.staging CNAME staging",
		"sm.staging CNAME staging",
		"cn.staging CNAME staging",
	}, "\n") + "\n"
	application, transport, output, _ := newDNSImportTestApp(t, nil, strings.NewReader(input))
	application.openPromptInput = func() (io.ReadCloser, error) {
		t.Fatal("dry-run import tried to open a prompt input")
		return nil, nil
	}

	if err := application.runDNSImport([]string{"-", "--zone", "example.com", "--dry-run"}); err != nil {
		t.Fatalf("dns import: %v", err)
	}
	if got := dnsImportRequestCount(transport.requests, http.MethodPost); got != 0 {
		t.Fatalf("dry-run POST count = %d, want 0; requests = %#v", got, transport.requests)
	}
	for _, name := range []string{"kd.staging.example.com", "sm.staging.example.com", "cn.staging.example.com"} {
		want := "create CNAME " + name + " -> staging.example.com"
		if !strings.Contains(output.String(), want) {
			t.Fatalf("dry-run output does not contain %q:\n%s", want, output.String())
		}
	}
}
