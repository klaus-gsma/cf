package app

import (
	"strings"
	"unicode/utf8"
)

type dnsCommentEdit struct {
	note           *string // nil keeps the note, an empty string clears it.
	requester      *dnsAttributionIdentity
	clearRequester bool
}

func (e dnsCommentEdit) specified() bool {
	return e.note != nil || e.requester != nil || e.clearRequester
}

func (e *dnsCommentEdit) addFlag(flag, value string) error {
	switch flag {
	case "--comment", "--clear-comment":
		if e.note != nil {
			return failf("Specify --comment or --clear-comment only once.")
		}
		if err := validateDNSComment(value); err != nil {
			return err
		}
		for part := range strings.SplitSeq(value, ";") {
			if _, _, ok := parseDNSAttributionSegment(part); ok {
				return failf("Use --comment for the note and --requested-by for the requester. Author and editor credits are preserved automatically.")
			}
		}
		note := strings.TrimSpace(value)
		e.note = &note
	case "--requested-by", "--clear-requested-by":
		if e.requester != nil || e.clearRequester {
			return failf("Specify --requested-by or --clear-requested-by only once.")
		}
		if flag == "--clear-requested-by" {
			e.clearRequester = true
			return nil
		}
		requester, err := parseDNSAttributionIdentity(value)
		if err != nil {
			return failf("--requested-by must use Full Name <email> format: %v", err)
		}
		e.requester = &requester
	}
	return nil
}

// Replace only the requested parts of the comment. A semicolon in ordinary
// prose is not an attribution boundary unless the whole segment parses.
func (e dnsCommentEdit) apply(existing string, compact bool) string {
	var notes, credits []string
	var requesters []dnsAttributionIdentity
	for part := range strings.SplitSeq(existing, ";") {
		role, identity, ok := parseDNSAttributionSegment(part)
		if !ok {
			notes = append(notes, part)
			continue
		}
		if role == dnsAttributionRequested && (e.requester != nil || e.clearRequester) {
			requesters = append(requesters, identity)
			continue
		}
		credit := strings.TrimSpace(part)
		if compact {
			credit = dnsCompactAttributionSegment(role, identity)
		}
		credits = append(credits, credit)
	}
	note := strings.TrimSpace(strings.Join(notes, ";"))
	changed := e.clearRequester && len(requesters) != 0
	if e.note != nil && *e.note != note {
		note, changed = *e.note, true
	}
	if r := e.requester; r != nil {
		if len(requesters) != 1 || !strings.EqualFold(r.Email, requesters[0].Email) || !compact && r.Name != requesters[0].Name {
			changed = true
		}
		if compact {
			note = appendDNSCompactCommentSegment(note, dnsCompactAttributionSegment(dnsAttributionRequested, *r))
		} else {
			note = appendDNSCommentSegment(note, dnsAttributionSegment(dnsAttributionRequested, *r))
		}
	}
	if !changed {
		return existing
	}
	for _, credit := range credits {
		if compact {
			note = appendDNSCompactCommentSegment(note, credit)
		} else {
			note = appendDNSCommentSegment(note, credit)
		}
	}
	return note
}

// Reject malformed metadata instead of interpreting it as an empty tag list
// and overwriting unrelated tags when sending the new array.
func dnsUpdateRecordTags(record map[string]any) ([]string, bool) {
	switch raw := record["tags"].(type) {
	case nil:
		return []string{}, true
	case []any:
		for _, tag := range raw {
			if _, ok := tag.(string); !ok {
				return nil, false
			}
		}
	case []string:
	default:
		return nil, false
	}
	return dnsRecordTagValues(record), true
}

func (a *App) dnsMetadataChanges(zone zoneRef, record map[string]any, o dnsUpdateOptions) (map[string]any, map[string]any, error) {
	before, patch := map[string]any{}, map[string]any{}
	if !o.comment.specified() && !o.tags.specified() {
		return before, patch, nil
	}
	limit, err := a.dnsCommentLimitForZone(zone)
	if err != nil {
		return nil, nil, err
	}
	compact := limit == 100
	if o.tags.specified() {
		if compact {
			return nil, nil, failf("Cloudflare DNS record tags are unavailable on Free zones. No changes made.")
		}
		tags, ok := dnsUpdateRecordTags(record)
		if !ok {
			return nil, nil, failf("Cloudflare returned an invalid DNS tag list.")
		}
		updated, changed, err := o.tags.apply(tags)
		if err != nil {
			return nil, nil, err
		}
		if changed {
			before["tags"], patch["tags"] = tags, updated
		}
	}
	if o.comment.specified() {
		comment, ok := record["comment"].(string)
		if !ok && record["comment"] != nil {
			return nil, nil, failf("Cloudflare returned an invalid DNS comment.")
		}
		if edited := o.comment.apply(comment, compact); edited != comment {
			actor, err := a.currentDNSAttributionIdentity()
			if err != nil {
				return nil, nil, err
			}
			edited = dnsCreditEditor(edited, actor, compact)
			if n := utf8.RuneCountInString(edited); n > limit {
				return nil, nil, failf("The comment including attribution needs %d characters. This zone allows %d. Shorten the note with --comment.", n, limit)
			}
			if err := validateDNSComment(edited); err != nil {
				return nil, nil, err
			}
			before["comment"], patch["comment"] = comment, edited
		}
	}
	return before, patch, nil
}

func dnsMetadataConfirmed(original, saved, patch map[string]any) bool {
	if original["id"] != saved["id"] || original["type"] != saved["type"] ||
		normalizeDNSName(stringValue(original["name"])) != normalizeDNSName(stringValue(saved["name"])) {
		return false
	}
	if comment, changed := patch["comment"]; changed && saved["comment"] != comment {
		return false
	}
	for _, key := range []string{"ttl", "proxied"} {
		if want, changed := patch[key]; changed && jsonString(saved[key]) != jsonString(want) {
			return false
		}
	}
	if want, changed := patch["tags"].([]string); changed {
		tags, ok := dnsUpdateRecordTags(saved)
		return saved["tags"] != nil && ok && dnsUpdateTagsEqual(tags, want)
	}
	return true
}
