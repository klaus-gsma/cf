package app

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func dnsAttributionAddRequestCount(requests []dnsAddTestRequest, method, suffix string) int {
	count := 0
	for _, request := range requests {
		if request.method == method && strings.HasSuffix(request.url, suffix) {
			count++
		}
	}
	return count
}

func TestDNSSetMatchesCurrentActorEmailCaseInsensitivelyDespiteChangedName(t *testing.T) {
	existing := "Added by: Alice Previous-Name <ALICE@EXAMPLE.COM>"
	application, transport := newDNSSetAttributionTestApp(t, existing)

	if err := application.runDNSWrite("set", dnsAddArgs("www.example.com", "A", "192.0.2.2")); err != nil {
		t.Fatalf("dns set: %v", err)
	}

	put := dnsSetAttributionPut(t, transport.requests)
	if got := stringValue(put.body["comment"]); got != existing {
		t.Fatalf("updated comment = %q, want unchanged %q", got, existing)
	}
}

func TestDNSSetWithoutExistingRecordAttributesCreation(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)

	if err := application.runDNSWrite("set", dnsAddArgs("new.example.com", "A", "192.0.2.10")); err != nil {
		t.Fatalf("dns set as create: %v", err)
	}

	postIndex := dnsAddTestRequestIndex(transport.requests, http.MethodPost, "/dns_records")
	if postIndex < 0 {
		t.Fatalf("requests = %#v, want DNS POST", transport.requests)
	}
	if got, want := stringValue(transport.requests[postIndex].body["comment"]), "Added by: Ada Lovelace <ada@example.com>"; got != want {
		t.Fatalf("created comment = %q, want %q", got, want)
	}
}

func TestDNSSetExplicitCommentReplacementPreservesPriorAttribution(t *testing.T) {
	existing := "Old operator note; Requested by: Grace Hopper <grace@example.com>; Added by: Bob Builder <bob@example.com>; Edited by: Cy Engineer <cy@example.com>"
	application, transport := newDNSSetAttributionTestApp(t, existing)

	if err := application.runDNSWrite("set", dnsAddArgs(
		"www.example.com", "A", "192.0.2.2", "--comment", "Replacement note",
	)); err != nil {
		t.Fatalf("dns set: %v", err)
	}

	put := dnsSetAttributionPut(t, transport.requests)
	want := "Replacement note; Requested by: Grace Hopper <grace@example.com>; Added by: Bob Builder <bob@example.com>; Edited by: Cy Engineer <cy@example.com>; Edited by: Alice Operator <alice@example.com>"
	if got := stringValue(put.body["comment"]); got != want {
		t.Fatalf("updated comment = %q, want %q", got, want)
	}
}

func TestDNSAttributionCachesCurrentUserAcrossWrites(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)

	for _, name := range []string{"one.example.com", "two.example.com"} {
		if err := application.runDNSWrite("add", dnsAddArgs(name, "A", "192.0.2.10")); err != nil {
			t.Fatalf("dns add %s: %v", name, err)
		}
	}

	if got := dnsAttributionAddRequestCount(transport.requests, http.MethodGet, "/user"); got != 1 {
		t.Fatalf("GET /user count = %d, want 1; requests = %#v", got, transport.requests)
	}
	if got := dnsAttributionAddRequestCount(transport.requests, http.MethodPost, "/dns_records"); got != 2 {
		t.Fatalf("DNS POST count = %d, want 2; requests = %#v", got, transport.requests)
	}
}

func TestDNSAttributedCommentUnicodeCharacterLimit(t *testing.T) {
	const attribution = "Added by: Ada Lovelace <ada@example.com>"
	baseCharacters := dnsCommentMaximumCharacters - len([]rune("; ")) - len([]rune(attribution))

	t.Run("exactly 500 Unicode characters", func(t *testing.T) {
		application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
		comment := strings.Repeat("界", baseCharacters)

		if err := application.runDNSWrite("add", dnsAddArgs(
			"www.example.com", "A", "192.0.2.10", "--comment", comment,
		)); err != nil {
			t.Fatalf("dns add with exactly %d attributed characters: %v", dnsCommentMaximumCharacters, err)
		}

		postIndex := dnsAddTestRequestIndex(transport.requests, http.MethodPost, "/dns_records")
		if postIndex < 0 {
			t.Fatalf("requests = %#v, want DNS POST", transport.requests)
		}
		createdComment := stringValue(transport.requests[postIndex].body["comment"])
		if got := len([]rune(createdComment)); got != dnsCommentMaximumCharacters {
			t.Fatalf("created comment length = %d characters, want %d", got, dnsCommentMaximumCharacters)
		}
	})

	t.Run("501 Unicode characters", func(t *testing.T) {
		application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
		comment := strings.Repeat("界", baseCharacters+1)

		err := application.runDNSWrite("add", dnsAddArgs(
			"www.example.com", "A", "192.0.2.10", "--comment", comment,
		))
		if err == nil || !strings.Contains(err.Error(), "at most 500") {
			t.Fatalf("dns add error = %v, want 500-character limit", err)
		}
		if got := dnsAddMutationCount(transport.requests); got != 0 {
			t.Fatalf("oversized attributed comment made %d mutation(s): %#v", got, transport.requests)
		}
	})
}

func TestDNSAttributedCommentUsesZonePlanLimit(t *testing.T) {
	const attribution = "Added by: Ada Lovelace <ada@example.com>"
	baseCharacters := 101 - len([]rune("; ")) - len([]rune(attribution))
	for _, test := range []struct {
		name string
		plan string
	}{
		{name: "Free compacts attribution below 100 characters", plan: "free"},
		{name: "paid accepts 101 full attribution characters", plan: "pro"},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
			delete(application.dnsCommentLimits, dnsAddTestZoneID)
			baseTransport := application.client.transport
			planRequests := 0
			application.client.transport = dnsAddTransportFunc(func(ctx context.Context, input request) (response, error) {
				if input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/zones/"+dnsAddTestZoneID) {
					planRequests++
					return dnsAddTestResponse(map[string]any{
						"id": dnsAddTestZoneID, "name": "example.com",
						"plan": map[string]any{"legacy_id": test.plan},
					}), nil
				}
				return baseTransport.Do(ctx, input)
			})

			if err := application.runDNSWrite("add", dnsAddArgs(
				"www.example.com", "A", "192.0.2.10", "--comment", strings.Repeat("界", baseCharacters),
			)); err != nil {
				t.Fatalf("paid-zone dns add: %v", err)
			}
			postIndex := dnsAddTestRequestIndex(transport.requests, http.MethodPost, "/dns_records")
			if postIndex < 0 {
				t.Fatalf("requests = %#v, want DNS POST", transport.requests)
			}
			comment := stringValue(transport.requests[postIndex].body["comment"])
			if test.plan == "free" {
				if !strings.HasSuffix(comment, ";A:<ada@example.com>") || len([]rune(comment)) > 100 {
					t.Fatalf("Free-zone comment = %q, want compact attribution within 100 characters", comment)
				}
			} else if got := len([]rune(comment)); got != 101 {
				t.Fatalf("paid-zone comment length = %d, want 101", got)
			}
			if planRequests != 1 {
				t.Fatalf("zone plan requests = %d, want 1", planRequests)
			}
		})
	}
}

func TestDNSCommentRejectsCarriageReturnAndLineFeedBeforeAPIRequests(t *testing.T) {
	for _, test := range []struct {
		name    string
		comment string
	}{
		{name: "carriage return", comment: "first\rsecond"},
		{name: "line feed", comment: "first\nsecond"},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
			err := application.runDNSWrite("add", dnsAddArgs(
				"www.example.com", "A", "192.0.2.10", "--comment", test.comment,
			))
			if err == nil || !strings.Contains(err.Error(), "line breaks") {
				t.Fatalf("dns add error = %v, want invalid line-break error", err)
			}
			if len(transport.requests) != 0 {
				t.Fatalf("invalid comment made API requests: %#v", transport.requests)
			}
		})
	}
}

func TestDNSAddNoOpPathsAvoidCurrentUserLookup(t *testing.T) {
	duplicate := []map[string]any{{
		"id": "existing-a", "type": "A", "name": "www.example.com", "content": "192.0.2.10",
		"proxied": true, "ttl": 1,
	}}
	for _, test := range []struct {
		name  string
		extra []string
	}{
		{name: "duplicate"},
		{name: "forced duplicate", extra: []string{"--force"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, transport, _, _ := newDNSAddTestApp(t, duplicate, nil)
			_ = application.runDNSWrite("add", dnsAddArgs(
				"www.example.com", "A", "192.0.2.10", test.extra...,
			))
			if got := dnsAttributionAddRequestCount(transport.requests, http.MethodGet, "/user"); got != 0 {
				t.Fatalf("GET /user count = %d, want 0; requests = %#v", got, transport.requests)
			}
			if got := dnsAddMutationCount(transport.requests); got != 0 {
				t.Fatalf("duplicate add made %d mutation(s): %#v", got, transport.requests)
			}
		})
	}

	t.Run("cancelled RRset add", func(t *testing.T) {
		existing := []map[string]any{{
			"id": "existing-a", "type": "A", "name": "www.example.com", "content": "192.0.2.1",
			"proxied": true, "ttl": 1,
		}}
		application, transport, _, _ := newDNSAddTestApp(t, existing, strings.NewReader("n\n"))

		err := application.runDNSWrite("add", dnsAddArgs("www.example.com", "A", "192.0.2.2"))
		if err == nil || err.Error() != "Cancelled." {
			t.Fatalf("dns add error = %v, want Cancelled", err)
		}
		if got := dnsAttributionAddRequestCount(transport.requests, http.MethodGet, "/user"); got != 0 {
			t.Fatalf("GET /user count = %d, want 0; requests = %#v", got, transport.requests)
		}
		if got := dnsAddMutationCount(transport.requests); got != 0 {
			t.Fatalf("cancelled add made %d mutation(s): %#v", got, transport.requests)
		}
	})
}

func TestDNSAddRetainsRequestedAndAddedRolesForSamePerson(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)

	if err := application.runDNSWrite("add", dnsAddArgs(
		"www.example.com", "A", "192.0.2.10",
		"--requested-by", "Ada Lovelace <ADA@EXAMPLE.COM>",
	)); err != nil {
		t.Fatalf("dns add: %v", err)
	}

	postIndex := dnsAddTestRequestIndex(transport.requests, http.MethodPost, "/dns_records")
	if postIndex < 0 {
		t.Fatalf("requests = %#v, want DNS POST", transport.requests)
	}
	want := "Requested by: Ada Lovelace <ADA@EXAMPLE.COM>; Added by: Ada Lovelace <ada@example.com>"
	if got := stringValue(transport.requests[postIndex].body["comment"]); got != want {
		t.Fatalf("created comment = %q, want %q", got, want)
	}
}

func TestDNSAddForceRetryRequiresAllRequestedMetadata(t *testing.T) {
	for _, test := range []struct {
		name      string
		extra     []string
		duplicate map[string]any
	}{
		{
			name:  "TTL differs",
			extra: []string{"--ttl", "300"},
			duplicate: map[string]any{
				"id": "concurrent", "type": "A", "name": "www.example.com", "content": "192.0.2.10",
				"proxied": true, "ttl": 1, "comment": "Added by: Ada Lovelace <ada@example.com>",
			},
		},
		{
			name:  "tags differ",
			extra: []string{"--tag", "owner:edge"},
			duplicate: map[string]any{
				"id": "concurrent", "type": "A", "name": "www.example.com", "content": "192.0.2.10",
				"proxied": true, "ttl": 1, "comment": "Added by: Ada Lovelace <ada@example.com>",
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			application, _, output, errors := newDNSAddTestApp(t, nil, nil)
			getCount := 0
			application.client.transport = dnsAddTransportFunc(func(_ context.Context, input request) (response, error) {
				switch {
				case input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/user"):
					return dnsAddTestResponse(dnsAddTestUser), nil
				case input.Method == http.MethodGet && strings.Contains(input.URL, "/dns_records?"):
					getCount++
					if getCount == 1 {
						return dnsAddTestResponse([]any{}), nil
					}
					return dnsAddTestResponse([]any{test.duplicate}), nil
				case input.Method == http.MethodPost:
					return response{
						Status: http.StatusConflict, Headers: make(http.Header),
						Body: compactJSON(map[string]any{
							"success": false,
							"errors":  []any{map[string]any{"code": 81057, "message": "record already exists"}},
						}),
					}, nil
				default:
					t.Fatalf("unexpected request: %s %s", input.Method, input.URL)
					return response{}, nil
				}
			})

			args := dnsAddArgs("www.example.com", "A", "192.0.2.10", "--force")
			args = append(args, test.extra...)
			if err := application.runDNSWrite("add", args); err != nil {
				t.Fatalf("forced add: %v", err)
			}
			if output.Len() != 0 {
				t.Fatalf("failed create wrote success output: %q", output.String())
			}
			warning := strings.ToLower(errors.String())
			if !strings.Contains(warning, "do not match") || !strings.Contains(warning, "skipped") {
				t.Fatalf("retry warning = %q, want metadata mismatch skip", errors.String())
			}
			if strings.Contains(warning, "desired state as satisfied") {
				t.Fatalf("retry falsely reported mismatched metadata as satisfied: %q", errors.String())
			}
		})
	}
}
