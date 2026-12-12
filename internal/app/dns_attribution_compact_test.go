package app

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func useDNSAttributionZonePlan(t *testing.T, application *App, plan, zoneName string) *int {
	t.Helper()
	delete(application.dnsCommentLimits, dnsAddTestZoneID)
	baseTransport := application.client.transport
	planRequests := 0
	application.client.transport = dnsAddTransportFunc(func(ctx context.Context, input request) (response, error) {
		if input.Method == http.MethodGet && strings.HasSuffix(input.URL, "/zones/"+dnsAddTestZoneID) {
			planRequests++
			return dnsAddTestResponse(map[string]any{
				"id": dnsAddTestZoneID, "name": zoneName,
				"plan": map[string]any{"legacy_id": plan},
			}), nil
		}
		return baseTransport.Do(ctx, input)
	})
	return &planRequests
}

func useDNSAttributionActor(application *App, name, email string) {
	application.dnsActor = &dnsAttributionIdentity{Name: name, Email: email}
}

func TestDNSAddFreeZoneUsesCompactRequestedAndAddedAttribution(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	planRequests := useDNSAttributionZonePlan(t, application, "free", "example.com")

	if err := application.runDNSWrite("add", dnsAddArgs(
		"www.example.com", "A", "192.0.2.10",
		"--requested-by", "Grace Hopper <grace@example.com>",
	)); err != nil {
		t.Fatalf("free-zone dns add: %v", err)
	}

	postIndex := dnsAddTestRequestIndex(transport.requests, http.MethodPost, "/dns_records")
	if postIndex < 0 {
		t.Fatalf("requests = %#v, want DNS POST", transport.requests)
	}
	want := "R:<grace@example.com>;A:<ada@example.com>"
	if got := stringValue(transport.requests[postIndex].body["comment"]); got != want {
		t.Fatalf("created comment = %q, want compact Free-zone attribution %q", got, want)
	}
	if *planRequests != 1 {
		t.Fatalf("zone plan requests = %d, want 1", *planRequests)
	}
}

func TestDNSSetFreeZoneMigratesLongAttributionToCompactDogCatCase(t *testing.T) {
	const existing = "Requested by: Dog <dog@example.com>; Added by: Cat <cat@example.net>"
	application, transport := newDNSSetAttributionTestApp(t, existing)
	transport.record["name"] = "dog.example.org"
	useDNSAttributionActor(application, "Jamie Smith", "jamie@example.com")
	planRequests := useDNSAttributionZonePlan(t, application, "free", "example.org")

	if err := application.runDNSWrite("set", dnsAddArgs("dog.example.org", "A", "1.1.1.1")); err != nil {
		t.Fatalf("free-zone dns set: %v", err)
	}

	put := dnsSetAttributionPut(t, transport.requests)
	want := "R:<dog@example.com>;A:<cat@example.net>;E:<jamie@example.com>"
	if got := stringValue(put.body["comment"]); got != want {
		t.Fatalf("updated comment = %q, want compact migrated attribution %q", got, want)
	}
	if got := stringValue(put.body["content"]); got != "1.1.1.1" {
		t.Fatalf("updated content = %q, want 1.1.1.1", got)
	}
	if *planRequests != 1 {
		t.Fatalf("zone plan requests = %d, want 1", *planRequests)
	}
}

func TestDNSSetPaidZoneKeepsFullAttributionNames(t *testing.T) {
	const existing = "Requested by: Dog <dog@example.com>; Added by: Cat <cat@example.net>"
	application, transport := newDNSSetAttributionTestApp(t, existing)
	transport.record["name"] = "dog.example.org"
	useDNSAttributionActor(application, "Jamie Smith", "jamie@example.com")
	planRequests := useDNSAttributionZonePlan(t, application, "business", "example.org")

	if err := application.runDNSWrite("set", dnsAddArgs("dog.example.org", "A", "1.1.1.1")); err != nil {
		t.Fatalf("paid-zone dns set: %v", err)
	}

	put := dnsSetAttributionPut(t, transport.requests)
	want := existing + "; Edited by: Jamie Smith <jamie@example.com>"
	if got := stringValue(put.body["comment"]); got != want {
		t.Fatalf("updated comment = %q, want full paid-zone attribution %q", got, want)
	}
	if *planRequests != 1 {
		t.Fatalf("zone plan requests = %d, want 1", *planRequests)
	}
}

func TestDNSSetFreeZoneTruncatesCompactAttributionAtOneHundredCharacters(t *testing.T) {
	existing := strings.Repeat("x", 93)
	application, transport := newDNSSetAttributionTestApp(t, existing)
	useDNSAttributionActor(application, "Jamie Smith", "jamie@example.com")
	useDNSAttributionZonePlan(t, application, "free", "example.com")

	if err := application.runDNSWrite("set", dnsAddArgs("www.example.com", "A", "192.0.2.2")); err != nil {
		t.Fatalf("free-zone dns set: %v", err)
	}

	put := dnsSetAttributionPut(t, transport.requests)
	want := existing + ";E:<jam"
	comment := stringValue(put.body["comment"])
	if comment != want {
		t.Fatalf("updated comment = %q, want truncated compact attribution %q", comment, want)
	}
	if got := len([]rune(comment)); got != 100 {
		t.Fatalf("updated comment length = %d, want 100 characters", got)
	}
	if dnsCommentHasAttribution(comment, []dnsAttributionRole{dnsAttributionEdited}, "jamie@example.com") {
		t.Fatalf("truncated attribution %q must not count as a complete editor identity", comment)
	}
}

func TestDNSSetFreeZoneTruncatesCompactAttributionByUnicodeCharacters(t *testing.T) {
	existing := strings.Repeat("界", 93)
	application, transport := newDNSSetAttributionTestApp(t, existing)
	useDNSAttributionActor(application, "Jamie Smith", "jamie@example.com")
	useDNSAttributionZonePlan(t, application, "free", "example.com")

	if err := application.runDNSWrite("set", dnsAddArgs("www.example.com", "A", "192.0.2.2")); err != nil {
		t.Fatalf("free-zone dns set: %v", err)
	}

	put := dnsSetAttributionPut(t, transport.requests)
	want := existing + ";E:<jam"
	comment := stringValue(put.body["comment"])
	if comment != want {
		t.Fatalf("updated comment = %q, want rune-truncated compact attribution %q", comment, want)
	}
	if got := len([]rune(comment)); got != 100 {
		t.Fatalf("updated comment length = %d Unicode characters, want 100", got)
	}
	if got := len(comment); got <= 100 {
		t.Fatalf("updated UTF-8 byte length = %d, want more than 100 to prove truncation is character-based", got)
	}
}

func TestDNSSetFreeZoneCompleteCompactActorSuppressesEditedAttribution(t *testing.T) {
	const existing = "A:<jamie@example.com>"
	application, transport := newDNSSetAttributionTestApp(t, existing)
	useDNSAttributionActor(application, "Jamie Smith", "jamie@example.com")
	useDNSAttributionZonePlan(t, application, "free", "example.com")

	if err := application.runDNSWrite("set", dnsAddArgs("www.example.com", "A", "192.0.2.2")); err != nil {
		t.Fatalf("free-zone dns set: %v", err)
	}

	put := dnsSetAttributionPut(t, transport.requests)
	if got := stringValue(put.body["comment"]); got != existing {
		t.Fatalf("updated comment = %q, want existing complete actor attribution %q without E:", got, existing)
	}
}

func TestDNSSetFreeZoneCanonicalizesExactRoleDuplicatesButPreservesDistinctRoles(t *testing.T) {
	const existing = "Requested by: Dog <dog@example.com>;R:<DOG@example.com>;Added by: Dog <dog@example.com>;A:<DOG@example.com>"
	application, transport := newDNSSetAttributionTestApp(t, existing)
	useDNSAttributionActor(application, "Jamie Smith", "jamie@example.com")
	useDNSAttributionZonePlan(t, application, "free", "example.com")

	if err := application.runDNSWrite("set", dnsAddArgs("www.example.com", "A", "192.0.2.2")); err != nil {
		t.Fatalf("free-zone dns set: %v", err)
	}

	put := dnsSetAttributionPut(t, transport.requests)
	want := "R:<dog@example.com>;A:<dog@example.com>;E:<jamie@example.com>"
	if got := stringValue(put.body["comment"]); got != want {
		t.Fatalf("updated comment = %q, want exact-role deduplication with R and A retained as %q", got, want)
	}
}

func TestDNSAddFreeZoneRejectsExplicitCommentOverOneHundredCharactersWithoutMutation(t *testing.T) {
	application, transport, _, _ := newDNSAddTestApp(t, nil, nil)
	useDNSAttributionZonePlan(t, application, "free", "example.com")

	err := application.runDNSWrite("add", dnsAddArgs(
		"www.example.com", "A", "192.0.2.10", "--comment", strings.Repeat("界", 101),
	))
	if err == nil || !strings.Contains(err.Error(), "100") {
		t.Fatalf("free-zone dns add error = %v, want explicit 100-character limit", err)
	}
	if got := dnsAddMutationCount(transport.requests); got != 0 {
		t.Fatalf("oversized explicit Free-zone comment made %d mutation(s): %#v", got, transport.requests)
	}
}

func TestDNSCommentCompactAttributionRequiresClosingAngleBracket(t *testing.T) {
	if dnsCommentHasAttribution("E:<jamie@example.com", []dnsAttributionRole{dnsAttributionEdited}, "jamie@example.com") {
		t.Fatal("compact attribution without a closing angle bracket must not be treated as complete")
	}
	if !dnsCommentHasAttribution("E:<JAMIE@EXAMPLE.COM>", []dnsAttributionRole{dnsAttributionEdited}, "jamie@example.com") {
		t.Fatal("complete compact attribution should match its email case-insensitively")
	}
}
