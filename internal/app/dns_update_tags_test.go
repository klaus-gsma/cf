package app

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestDNSUpdateTagEdits(t *testing.T) {
	existing := []string{"OwNeR:Ops", "owner:ops", "legacy", "Region:EU"}
	before := slices.Clone(existing)
	var edit dnsTagEdit
	for _, item := range [][2]string{
		{"--tag", "owner:Ops"}, {"--add-tag", "contact:Smith, Jane"},
		{"--tags", "site, Stage:Test"}, {"--add-tags", "SITE,foo:bar:baz"},
		{"--remove-tag", "OWNER:ops"}, {"--remove-tags", "LEGACY,stale"},
	} {
		if err := edit.addFlag(item[0], item[1]); err != nil {
			t.Fatal(err)
		}
	}
	got, changed, err := edit.apply(existing)
	want := []string{"OwNeR:Ops", "Region:EU", "contact:Smith, Jane", "site", "Stage:Test", "foo:bar:baz"}
	if err != nil || !changed || !slices.Equal(got, want) || !slices.Equal(existing, before) {
		t.Fatalf("got %q changed=%v err=%v, original=%q", got, changed, err, existing)
	}
	if again, changed, err := edit.apply(got); err != nil || changed || !slices.Equal(again, want) {
		t.Fatalf("repeat returned %q changed=%v err=%v", again, changed, err)
	}
	if !dnsUpdateTagsEqual(existing, []string{"region:EU", "legacy", "OWNER:ops", "owner:Ops"}) ||
		dnsUpdateTagsEqual(existing, []string{"region:EU", "legacy", "owner:Ops", "owner:Ops"}) {
		t.Fatal("response comparison must ignore order and key case but preserve values")
	}
}

func TestDNSUpdateKeepsUnrelatedDuplicateTags(t *testing.T) {
	existing := []string{"Team:Ops", "team:Ops"}
	var edit dnsTagEdit
	if err := edit.addFlag("--remove-tag", "missing"); err != nil {
		t.Fatal(err)
	}
	if got, changed, err := edit.apply(existing); err != nil || changed || !slices.Equal(got, existing) {
		t.Fatalf("unexpected tag change: %q changed=%v err=%v", got, changed, err)
	}
}

func TestDNSUpdateRemoveFinalTag(t *testing.T) {
	for _, item := range [][2]string{{"--remove-tag", "OLD"}, {"--clear-tags", ""}} {
		var edit dnsTagEdit
		if err := edit.addFlag(item[0], item[1]); err != nil {
			t.Fatal(err)
		}
		got, changed, err := edit.apply([]string{"old"})
		if err != nil || !changed || got == nil || len(got) != 0 {
			t.Fatalf("%s returned %#v changed=%v err=%v", item[0], got, changed, err)
		}
		if _, changed, err := edit.apply(nil); err != nil || changed {
			t.Fatalf("repeat %s changed=%v err=%v", item[0], changed, err)
		}
	}
}

func TestDNSUpdateTagLimitsAndConflicts(t *testing.T) {
	for _, value := range []string{"", "bad tag", "a,,b", "x:y\nz", ":missing", strings.Repeat("a", 33), "x:" + strings.Repeat("é", 101)} {
		var edit dnsTagEdit
		if err := edit.addFlag("--tags", value); err == nil {
			t.Errorf("accepted invalid tag list %q", value)
		}
	}
	for _, pair := range [][4]string{
		{"--tag", "Env:prod", "--remove-tag", "env:prod"},
		{"--clear-tags", "", "--add-tags", "a,b"},
		{"--remove-tag", "a", "--clear-tags", ""},
	} {
		var edit dnsTagEdit
		if err := edit.addFlag(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
		if err := edit.addFlag(pair[2], pair[3]); err == nil {
			t.Errorf("accepted conflicting flags %v", pair)
		}
	}
	existing := make([]string, 20)
	for i := range existing {
		existing[i] = fmt.Sprintf("tag-%d", i)
	}
	var edit dnsTagEdit
	if err := edit.addFlag("--tag", strings.Repeat("a", 32)+":"+strings.Repeat("é", 100)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := edit.apply(existing); err == nil {
		t.Fatal("accepted more than 20 tags")
	}
	if err := edit.addFlag("--remove-tag", "tag-1"); err != nil {
		t.Fatal(err)
	}
	if got, changed, err := edit.apply(existing); err != nil || !changed || len(got) != 20 {
		t.Fatalf("failed to swap tags at the limit: got %q changed=%v err=%v", got, changed, err)
	}
}
