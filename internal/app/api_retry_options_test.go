package app

import (
	"strings"
	"testing"
)

func TestAPIOptionsRejectRetryCountsAboveRuntimeLimit(t *testing.T) {
	application := &App{env: &Environment{values: map[string]string{}}, client: &Client{base: cloudflareAPIBase}}

	options, err := application.parseAPIOptions([]string{"/user", "--retry", "21"})
	if err != nil {
		t.Fatalf("parse --retry: %v", err)
	}
	if err := application.prepareAPIOptions(&options); err == nil || !strings.Contains(err.Error(), "cannot exceed 20") {
		t.Fatalf("prepare --retry=21 error = %v", err)
	}

	application.env.values["CF_API_RETRIES"] = "999999"
	options, err = application.parseAPIOptions([]string{"/user"})
	if err != nil {
		t.Fatalf("parse environment retry: %v", err)
	}
	if err := application.prepareAPIOptions(&options); err == nil || !strings.Contains(err.Error(), "cannot exceed 20") {
		t.Fatalf("prepare CF_API_RETRIES error = %v", err)
	}
}

func TestAPIOptionsAcceptRuntimeRetryLimit(t *testing.T) {
	application := &App{env: &Environment{values: map[string]string{}}, client: &Client{base: cloudflareAPIBase}}
	options, err := application.parseAPIOptions([]string{"/user", "--retry=20"})
	if err != nil {
		t.Fatalf("parse --retry=20: %v", err)
	}
	if err := application.prepareAPIOptions(&options); err != nil {
		t.Fatalf("prepare --retry=20: %v", err)
	}
	if options.retries != maxAPIRetries {
		t.Fatalf("retry count = %d, want %d", options.retries, maxAPIRetries)
	}
}
