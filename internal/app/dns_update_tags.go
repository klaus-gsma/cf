package app

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const dnsMaxRecordTags = 20

type dnsTagEdit struct {
	clear bool
	add   []string
	// A specified tag is either added (true) or removed (false).
	changes map[string]bool
}

func (e dnsTagEdit) specified() bool {
	return e.clear || len(e.changes) > 0
}

// Cloudflare folds only tag names. Keep the entire value after the first
// colon, including its case, spaces and any further colons.
func dnsUpdateTagKey(tag string) string {
	name, value, _ := strings.Cut(tag, ":")
	return strings.ToLower(name) + ":" + value
}

func (e *dnsTagEdit) addFlag(flag, value string) error {
	if e.clear || flag == "--clear-tags" && e.specified() {
		return failf("Use --clear-tags by itself or specify the tags to add and remove.")
	}
	switch flag {
	case "--clear-tags":
		if value != "" {
			return failf("--clear-tags does not take a value.")
		}
		e.clear = true
		return nil
	case "--tag", "--tags", "--add-tag", "--add-tags", "--remove-tag", "--remove-tags":
	default:
		return failf("Unknown tag option %q.", flag)
	}
	if !utf8.ValidString(value) || strings.IndexFunc(value, func(r rune) bool { return !unicode.IsGraphic(r) }) >= 0 {
		return failf("%s requires single-line tags with graphic Unicode characters.", flag)
	}
	add := !strings.HasPrefix(flag, "--remove-")
	tags := []string{value}
	if strings.HasSuffix(flag, "s") {
		tags = strings.Split(value, ",")
		for i := range tags {
			tags[i] = strings.TrimSpace(tags[i])
		}
	}
	if e.changes == nil {
		e.changes = make(map[string]bool)
	}
	for _, tag := range tags {
		name, val, _ := strings.Cut(tag, ":")
		if err := validateDNSBindCFTagName(name); err != nil {
			return failf("Invalid %s value: %v.", flag, err)
		}
		if utf8.RuneCountInString(val) > 100 {
			return failf("The value of tag %q exceeds 100 characters.", name)
		}
		key := dnsUpdateTagKey(tag)
		if previous, ok := e.changes[key]; ok {
			if previous != add {
				return failf("Cannot add and remove tag %q in the same update.", tag)
			}
			continue
		}
		e.changes[key] = add
		if add {
			e.add = append(e.add, tag)
			if len(e.add) > dnsMaxRecordTags {
				return failf("Cloudflare allows at most %d tags per DNS record.", dnsMaxRecordTags)
			}
		}
	}
	return nil
}

func (e dnsTagEdit) apply(existing []string) ([]string, bool, error) {
	if !e.specified() {
		return existing, false, nil
	}
	if e.clear {
		return []string{}, len(existing) > 0, nil
	}
	// Keep the original spelling and order of retained tags. A non-nil
	// empty slice sends [] when removing the last tag.
	updated := make([]string, 0, len(existing)+len(e.add))
	seen := make(map[string]bool)
	for _, tag := range existing {
		key := dnsUpdateTagKey(tag)
		if add, specified := e.changes[key]; specified && !add {
			continue
		}
		seen[key] = true
		updated = append(updated, tag)
	}
	for _, tag := range e.add {
		if !seen[dnsUpdateTagKey(tag)] {
			updated = append(updated, tag)
		}
	}
	if len(updated) > dnsMaxRecordTags {
		return nil, false, failf("The updated DNS record would have %d tags. Cloudflare allows at most %d.", len(updated), dnsMaxRecordTags)
	}
	return updated, !slices.Equal(existing, updated), nil
}

func dnsUpdateTagsEqual(a, b []string) bool {
	keys := func(tags []string) []string {
		result := make([]string, len(tags))
		for i, tag := range tags {
			result[i] = dnsUpdateTagKey(tag)
		}
		return result
	}
	return dnsStringMultisetsEqual(keys(a), keys(b))
}
