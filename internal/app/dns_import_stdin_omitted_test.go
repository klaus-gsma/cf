package app

import (
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestDNSImportOmittedSourceMatchesExplicitStdin(t *testing.T) {
	zoneText := "www.example.com. 300 IN A 192.0.2.10\n"
	type result struct {
		requests []dnsImportTestRequest
		stdout   string
		stderr   string
	}
	run := func(t *testing.T, args []string) result {
		t.Helper()
		application, transport, output, errors := newDNSImportTestApp(t, nil, strings.NewReader(zoneText))
		application.openPromptInput = func() (io.ReadCloser, error) {
			t.Fatal("noninteractive import tried to open a prompt input")
			return nil, nil
		}
		if err := application.runDNSImport(args); err != nil {
			t.Fatalf("dns import %v: %v", args, err)
		}
		batch := dnsImportBatchRequest(t, transport.requests)
		posts := dnsImportPostedRecords(t, batch)
		if len(posts) != 1 || stringValue(posts[0]["name"]) != "www.example.com" || stringValue(posts[0]["content"]) != "192.0.2.10" {
			t.Fatalf("batch posts = %#v", posts)
		}
		return result{requests: transport.requests, stdout: output.String(), stderr: errors.String()}
	}

	omitted := run(t, []string{"--zone", dnsImportTestZoneID, "--yes"})
	explicit := run(t, []string{"-", "--zone", dnsImportTestZoneID, "--yes"})
	if !reflect.DeepEqual(omitted, explicit) {
		t.Fatalf("omitted stdin import differs from explicit '-':\nomitted = %#v\nexplicit = %#v", omitted, explicit)
	}
}

func TestDNSImportOmittedSourceInfersZone(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{name: "absolute owner", input: "www.example.com. A 192.0.2.10\n"},
		{name: "origin and relative owner", input: "$ORIGIN example.com.\nwww A 192.0.2.10\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, transport, _, _ := newDNSImportTestApp(t, nil, strings.NewReader(test.input))
			application.openPromptInput = func() (io.ReadCloser, error) {
				t.Fatal("--yes import tried to open a prompt input")
				return nil, nil
			}
			if err := application.runDNSImport([]string{"--yes"}); err != nil {
				t.Fatalf("dns import: %v", err)
			}
			foundZoneLookup := false
			for _, request := range transport.requests {
				if request.method == http.MethodGet && strings.Contains(request.url, "/zones?") {
					foundZoneLookup = true
				}
			}
			if !foundZoneLookup {
				t.Fatalf("zone was not inferred through the zone list: %#v", transport.requests)
			}
			posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
			if len(posts) != 1 || stringValue(posts[0]["name"]) != "www.example.com" {
				t.Fatalf("batch posts = %#v", posts)
			}
		})
	}
}

func TestDNSImportOmittedSourceUsesSeparatePromptInput(t *testing.T) {
	zoneText := "www.example.com. A 192.0.2.10\n"

	t.Run("missing controlling terminal fails safely", func(t *testing.T) {
		application, transport, _, _ := newDNSImportTestApp(t, nil, strings.NewReader(zoneText))
		application.openPromptInput = func() (io.ReadCloser, error) {
			return nil, errors.New("no controlling terminal")
		}
		err := application.runDNSImport([]string{"--zone", dnsImportTestZoneID})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "terminal") || !strings.Contains(err.Error(), "--yes") {
			t.Fatalf("error = %v", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodGet) != 1 || dnsImportRequestCount(transport.requests, http.MethodPost) != 0 {
			t.Fatalf("requests = %#v", transport.requests)
		}
	})

	t.Run("yes with no RRset decision does not need a terminal", func(t *testing.T) {
		application, transport, _, _ := newDNSImportTestApp(t, nil, strings.NewReader(zoneText))
		application.openPromptInput = func() (io.ReadCloser, error) {
			t.Fatal("--yes import without a decision tried to open a prompt input")
			return nil, nil
		}
		if err := application.runDNSImport([]string{"--zone", dnsImportTestZoneID, "--yes"}); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		if dnsImportRequestCount(transport.requests, http.MethodPost) != 1 {
			t.Fatalf("requests = %#v", transport.requests)
		}
	})

	t.Run("RRset decision and confirmation come from prompt input", func(t *testing.T) {
		existing := []map[string]any{
			dnsImportExistingRecord("a-old", "A", "www.example.com", "192.0.2.1"),
		}
		application, transport, _, _ := newDNSImportTestApp(t, existing, strings.NewReader(zoneText))
		opened := 0
		application.openPromptInput = func() (io.ReadCloser, error) {
			opened++
			return io.NopCloser(strings.NewReader("a\ny\n")), nil
		}
		if err := application.runDNSImport([]string{"--zone", dnsImportTestZoneID, "--no-proxy"}); err != nil {
			t.Fatalf("dns import: %v", err)
		}
		if opened != 1 {
			t.Fatalf("prompt input opened %d times, want once", opened)
		}
		if dnsImportRequestCount(transport.requests, http.MethodGet) != 1 || dnsImportRequestCount(transport.requests, http.MethodPost) != 1 {
			t.Fatalf("requests = %#v", transport.requests)
		}
		posts := dnsImportPostedRecords(t, dnsImportBatchRequest(t, transport.requests))
		if len(posts) != 1 || stringValue(posts[0]["content"]) != "192.0.2.10" {
			t.Fatalf("batch posts = %#v", posts)
		}
	})
}

func TestDNSImportOmittedSourceInvalidInputMakesNoRequests(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty", input: "\n; only a comment\n", want: "contains no records"},
		{name: "malformed", input: "bad.example.com. FOO unsupported\n", want: "record type FOO is not supported"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			application, transport, _, _ := newDNSImportTestApp(t, nil, strings.NewReader(test.input))
			application.openPromptInput = func() (io.ReadCloser, error) {
				t.Fatal("invalid input tried to open a prompt input")
				return nil, nil
			}
			err := application.runDNSImport([]string{"--zone", dnsImportTestZoneID, "--yes"})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want text %q", err, test.want)
			}
			if len(transport.requests) != 0 {
				t.Fatalf("invalid stdin import made requests: %#v", transport.requests)
			}
		})
	}
}

func TestDNSImportOmittedSourceUsageAndSafety(t *testing.T) {
	if !strings.Contains(helpText(nil, "dns import"), "cf dns import [file|-]") {
		t.Fatalf("DNS import help does not advertise optional import source")
	}
	application, _, _, _ := newDNSImportTestApp(t, nil, strings.NewReader(""))
	options, err := application.parseDNSImportOptions(nil)
	if err != nil {
		t.Fatalf("parse bare dns import: %v", err)
	}
	if options.file != "-" {
		t.Fatalf("omitted source = %q, want stdin marker '-'", options.file)
	}
}

func TestDNSImportOmittedSourceRejectsTerminalStdinBeforeReading(t *testing.T) {
	application, transport, _, _ := newDNSImportTestApp(t, nil, dnsImportPanicReader{})
	application.inputTerminal = true
	application.openPromptInput = func() (io.ReadCloser, error) {
		t.Fatal("terminal stdin rejection tried to open a prompt input")
		return nil, nil
	}
	err := application.runDNSImport([]string{"--yes"})
	if err == nil || !strings.Contains(err.Error(), "stdin is a terminal") || !strings.Contains(err.Error(), "pipe zone data") {
		t.Fatalf("error = %v", err)
	}
	if len(transport.requests) != 0 {
		t.Fatalf("terminal stdin rejection made requests: %#v", transport.requests)
	}
}

type dnsImportPanicReader struct{}

func (dnsImportPanicReader) Read([]byte) (int, error) {
	panic("terminal stdin was read")
}
