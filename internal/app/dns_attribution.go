package app

import (
	"fmt"
	"net/http"
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"
)

const dnsCommentMaximumCharacters = 500

type dnsAttributionIdentity struct {
	Name  string
	Email string
}

type dnsAttributionRole string

const (
	dnsAttributionAdded     dnsAttributionRole = "Added by"
	dnsAttributionRequested dnsAttributionRole = "Requested by"
	dnsAttributionEdited    dnsAttributionRole = "Edited by"
)

func parseDNSAttributionIdentity(value string) (dnsAttributionIdentity, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return dnsAttributionIdentity{}, fmt.Errorf("value is empty")
	}
	address, err := mail.ParseAddress(value)
	if err != nil {
		return dnsAttributionIdentity{}, fmt.Errorf("invalid address")
	}
	return newDNSAttributionIdentity(address.Name, address.Address)
}

func newDNSAttributionIdentity(name, email string) (dnsAttributionIdentity, error) {
	identity := dnsAttributionIdentity{Name: strings.TrimSpace(name), Email: strings.TrimSpace(email)}
	if identity.Name == "" || identity.Email == "" {
		return dnsAttributionIdentity{}, fmt.Errorf("both a full name and email address are required")
	}
	if strings.ContainsAny(identity.Name, ";<>\r\n") || strings.ContainsAny(identity.Email, ";<>\r\n") {
		return dnsAttributionIdentity{}, fmt.Errorf("name and email cannot contain semicolons, angle brackets, or line breaks")
	}
	if parsedEmail, err := mail.ParseAddress(identity.Email); err != nil || parsedEmail.Name != "" || !strings.EqualFold(parsedEmail.Address, identity.Email) {
		return dnsAttributionIdentity{}, fmt.Errorf("invalid email address")
	}
	for _, character := range identity.Name {
		if !unicode.IsGraphic(character) {
			return dnsAttributionIdentity{}, fmt.Errorf("name must contain only graphic Unicode characters")
		}
	}
	return identity, nil
}

func (identity dnsAttributionIdentity) String() string {
	return identity.Name + " <" + identity.Email + ">"
}

func (a *App) currentDNSAttributionIdentity() (dnsAttributionIdentity, error) {
	if a.dnsActor != nil || a.dnsActorErr != nil {
		if a.dnsActor == nil {
			return dnsAttributionIdentity{}, a.dnsActorErr
		}
		return *a.dnsActor, nil
	}
	if identity, configured, err := a.configuredDNSAttributionIdentity(); configured {
		if err != nil {
			a.dnsActorErr = err
			return dnsAttributionIdentity{}, err
		}
		a.dnsActor = &identity
		return identity, nil
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, a.client.base+"/user", nil)
	if err != nil {
		a.dnsActorErr = plainExitf(3, "DNS attribution requires the current Cloudflare user's name and email. API tokens need User Details Read; account-owned tokens cannot identify a person. GET /user failed: %v", err)
		return dnsAttributionIdentity{}, a.dnsActorErr
	}
	user, err := envelopeResultMap(envelope)
	if err != nil {
		a.dnsActorErr = plainExitf(3, "DNS attribution requires the current Cloudflare user's name and email. GET /user returned an unexpected result: %v", err)
		return dnsAttributionIdentity{}, a.dnsActorErr
	}
	name := strings.TrimSpace(strings.TrimSpace(stringValue(user["first_name"])) + " " + strings.TrimSpace(stringValue(user["last_name"])))
	email := strings.TrimSpace(stringValue(user["email"]))
	if name == "" || email == "" {
		a.dnsActorErr = failf("Cloudflare user profile must include a name and email for DNS attribution; update the profile before writing DNS records.")
		return dnsAttributionIdentity{}, a.dnsActorErr
	}
	identity, err := newDNSAttributionIdentity(name, email)
	if err != nil {
		a.dnsActorErr = failf("Cloudflare user profile has an unusable name or email for DNS attribution: %v", err)
		return dnsAttributionIdentity{}, a.dnsActorErr
	}
	a.dnsActor = &identity
	return identity, nil
}

func (a *App) configuredDNSAttributionIdentity() (dnsAttributionIdentity, bool, error) {
	if a.env == nil {
		return dnsAttributionIdentity{}, false, nil
	}
	firstNameRaw := a.env.Get("CF_FIRST_NAME")
	lastNameRaw := a.env.Get("CF_LAST_NAME")
	if firstNameRaw == "" && lastNameRaw == "" {
		return dnsAttributionIdentity{}, false, nil
	}
	firstName := strings.TrimSpace(firstNameRaw)
	lastName := strings.TrimSpace(lastNameRaw)
	email := strings.TrimSpace(a.env.Get("CF_API_EMAIL"))
	if firstName == "" || lastName == "" || email == "" {
		return dnsAttributionIdentity{}, true, failf("Local DNS attribution requires CF_FIRST_NAME, CF_LAST_NAME, and CF_API_EMAIL (or CLOUDFLARE_EMAIL); configure all three, or remove both name fields to use GET /user.")
	}
	identity, err := newDNSAttributionIdentity(firstName+" "+lastName, email)
	if err != nil {
		return dnsAttributionIdentity{}, true, failf("Local DNS attribution identity is invalid: %v", err)
	}
	return identity, true, nil
}

func dnsAttributionSegment(role dnsAttributionRole, identity dnsAttributionIdentity) string {
	return string(role) + ": " + identity.String()
}

func dnsCompactAttributionRole(role dnsAttributionRole) string {
	switch role {
	case dnsAttributionRequested:
		return "R"
	case dnsAttributionAdded:
		return "A"
	case dnsAttributionEdited:
		return "E"
	default:
		return ""
	}
}

func dnsCompactAttributionSegment(role dnsAttributionRole, identity dnsAttributionIdentity) string {
	return dnsCompactAttributionRole(role) + ":<" + identity.Email + ">"
}

func appendDNSCommentSegment(comment, segment string) string {
	comment = strings.TrimSpace(comment)
	segment = strings.TrimSpace(segment)
	if comment == "" {
		return segment
	}
	if segment == "" {
		return comment
	}
	return strings.TrimRight(comment, "; ") + "; " + segment
}

func appendDNSCompactCommentSegment(comment, segment string) string {
	comment = strings.TrimSpace(comment)
	segment = strings.TrimSpace(segment)
	if comment == "" {
		return segment
	}
	if segment == "" {
		return comment
	}
	return strings.TrimRight(comment, "; ") + ";" + segment
}

func parseDNSAttributionSegment(segment string) (dnsAttributionRole, dnsAttributionIdentity, bool) {
	segment = strings.TrimSpace(segment)
	if len(segment) >= len("R:<a>") && segment[1:3] == ":<" && strings.HasSuffix(segment, ">") {
		var role dnsAttributionRole
		switch strings.ToUpper(segment[:1]) {
		case "R":
			role = dnsAttributionRequested
		case "A":
			role = dnsAttributionAdded
		case "E":
			role = dnsAttributionEdited
		}
		email := strings.TrimSpace(segment[3 : len(segment)-1])
		if role != "" && !strings.ContainsAny(email, "<>;\r\n") {
			if address, err := mail.ParseAddress(email); err == nil && address.Name == "" && strings.EqualFold(address.Address, email) {
				return role, dnsAttributionIdentity{Email: email}, true
			}
		}
		return "", dnsAttributionIdentity{}, false
	}
	for _, role := range []dnsAttributionRole{dnsAttributionAdded, dnsAttributionRequested, dnsAttributionEdited} {
		prefix := string(role) + ":"
		if len(segment) < len(prefix) || !strings.EqualFold(segment[:len(prefix)], prefix) {
			continue
		}
		value := strings.TrimSpace(segment[len(prefix):])
		left, right := strings.LastIndex(value, "<"), strings.LastIndex(value, ">")
		if left <= 0 || right != len(value)-1 || left >= right-1 {
			return "", dnsAttributionIdentity{}, false
		}
		identity := dnsAttributionIdentity{
			Name:  strings.TrimSpace(value[:left]),
			Email: strings.TrimSpace(value[left+1 : right]),
		}
		if identity.Name == "" || identity.Email == "" {
			return "", dnsAttributionIdentity{}, false
		}
		address, err := mail.ParseAddress(identity.Email)
		if err != nil || address.Name != "" || !strings.EqualFold(address.Address, identity.Email) {
			return "", dnsAttributionIdentity{}, false
		}
		return role, identity, true
	}
	return "", dnsAttributionIdentity{}, false
}

func dnsCompactAttributionComment(comment string) string {
	segments := strings.Split(comment, ";")
	result := ""
	seen := make(map[string]bool)
	for _, segment := range segments {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			continue
		}
		if role, identity, ok := parseDNSAttributionSegment(segment); ok {
			key := string(role) + "\x00" + strings.ToLower(identity.Email)
			if seen[key] {
				continue
			}
			seen[key] = true
			segment = dnsCompactAttributionSegment(role, identity)
		}
		result = appendDNSCompactCommentSegment(result, segment)
	}
	return result
}

func truncateDNSCommentCharacters(comment string, limit int) (string, bool) {
	characters := []rune(comment)
	if len(characters) <= limit {
		return comment, false
	}
	return string(characters[:limit]), true
}

func dnsCommentHasAttribution(comment string, roles []dnsAttributionRole, email string) bool {
	for _, segment := range strings.Split(comment, ";") {
		role, identity, ok := parseDNSAttributionSegment(segment)
		if !ok || !strings.EqualFold(identity.Email, email) {
			continue
		}
		for _, expected := range roles {
			if role == expected {
				return true
			}
		}
	}
	return false
}

func dnsReplaceCommentPreservingAttribution(existing, replacement string) string {
	result := strings.TrimSpace(replacement)
	seen := make(map[string]bool)
	for _, segment := range strings.Split(result, ";") {
		role, identity, ok := parseDNSAttributionSegment(segment)
		if ok {
			seen[string(role)+"\x00"+strings.ToLower(identity.Email)] = true
		}
	}
	for _, segment := range strings.Split(existing, ";") {
		role, identity, ok := parseDNSAttributionSegment(segment)
		if !ok {
			continue
		}
		key := string(role) + "\x00" + strings.ToLower(identity.Email)
		if seen[key] {
			continue
		}
		result = appendDNSCommentSegment(result, strings.TrimSpace(segment))
		seen[key] = true
	}
	return result
}

func validateDNSComment(comment string) error {
	if utf8.RuneCountInString(comment) > dnsCommentMaximumCharacters {
		return failf("DNS comment is %d characters; Cloudflare allows at most 500 (100 on Free zones).", utf8.RuneCountInString(comment))
	}
	for _, character := range comment {
		if !unicode.IsGraphic(character) {
			return failf("DNS comments can contain only graphic Unicode characters and cannot contain line breaks.")
		}
	}
	return nil
}

func (a *App) validateDNSCommentForZone(zone zoneRef, comment string) error {
	if err := validateDNSComment(comment); err != nil {
		return err
	}
	characters := utf8.RuneCountInString(comment)
	if characters <= 100 {
		return nil
	}
	limit, err := a.dnsCommentLimitForZone(zone)
	if err != nil {
		return err
	}
	if characters > limit {
		return failf("DNS comment is %d characters; Cloudflare allows at most %d on this zone's plan.", characters, limit)
	}
	return nil
}

func (a *App) dnsCommentLimitForZone(zone zoneRef) (int, error) {
	if limit, ok := a.dnsCommentLimits[zone.ID]; ok {
		return limit, nil
	}
	plan := strings.TrimSpace(zone.Plan)
	if plan == "" {
		envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, fmt.Sprintf("%s/zones/%s", a.client.base, zone.ID), nil)
		if err != nil {
			return 0, plainExitf(3, "Cannot determine the DNS comment limit for zone %s: %v", zone.Name, err)
		}
		result, err := envelopeResultMap(envelope)
		if err != nil {
			return 0, plainExitf(3, "Cannot determine the DNS comment limit for zone %s: Cloudflare returned an unexpected zone result.", zone.Name)
		}
		if value, ok := result["plan"].(map[string]any); ok {
			plan = strings.TrimSpace(stringValue(value["legacy_id"]))
		}
	}
	if plan == "" {
		return 0, failf("Cloudflare did not return the plan needed to determine the DNS comment limit for zone %s.", zone.Name)
	}
	limit := dnsCommentMaximumCharacters
	if strings.EqualFold(plan, "free") {
		limit = 100
	}
	if a.dnsCommentLimits == nil {
		a.dnsCommentLimits = make(map[string]int)
	}
	a.dnsCommentLimits[zone.ID] = limit
	return limit, nil
}

func (a *App) prepareDNSAttributionComment(zone zoneRef, comment string) (string, bool, error) {
	limit, err := a.dnsCommentLimitForZone(zone)
	if err != nil {
		return "", false, err
	}
	compact := limit == 100
	if compact {
		comment = dnsCompactAttributionComment(comment)
	}
	return comment, compact, nil
}

func (a *App) finishDNSAttributionComment(zone zoneRef, comment string, compact bool) (string, error) {
	if compact {
		var truncated bool
		comment, truncated = truncateDNSCommentCharacters(comment, 100)
		if truncated {
			fmt.Fprintln(a.err, "Warning: DNS attribution was truncated to Cloudflare's 100-character Free-zone comment limit; an incomplete final R:, A:, or E: value is not treated as a complete identity.")
		}
	}
	if err := a.validateDNSCommentForZone(zone, comment); err != nil {
		return "", err
	}
	return comment, nil
}

func (a *App) validateDNSExplicitAttributionComment(zone zoneRef, comment string) error {
	comment, _, err := a.prepareDNSAttributionComment(zone, comment)
	if err != nil {
		return err
	}
	return a.validateDNSCommentForZone(zone, comment)
}

func (a *App) prepareDNSCreateAttribution(zone zoneRef, options *dnsWriteOptions) error {
	actor, err := a.currentDNSAttributionIdentity()
	if err != nil {
		return err
	}
	if options.commentExplicit {
		if err := a.validateDNSExplicitAttributionComment(zone, options.comment); err != nil {
			return err
		}
	}
	comment, compact, err := a.prepareDNSAttributionComment(zone, options.comment)
	if err != nil {
		return err
	}
	originalComment := comment
	if options.requestedBy != nil && !dnsCommentHasAttribution(comment, []dnsAttributionRole{dnsAttributionRequested}, options.requestedBy.Email) {
		segment := dnsAttributionSegment(dnsAttributionRequested, *options.requestedBy)
		if compact {
			segment = dnsCompactAttributionSegment(dnsAttributionRequested, *options.requestedBy)
			comment = appendDNSCompactCommentSegment(comment, segment)
		} else {
			comment = appendDNSCommentSegment(comment, segment)
		}
	}
	if !dnsCommentHasAttribution(originalComment, []dnsAttributionRole{dnsAttributionAdded}, actor.Email) {
		segment := dnsAttributionSegment(dnsAttributionAdded, actor)
		if compact {
			segment = dnsCompactAttributionSegment(dnsAttributionAdded, actor)
			comment = appendDNSCompactCommentSegment(comment, segment)
		} else {
			comment = appendDNSCommentSegment(comment, segment)
		}
	}
	comment, err = a.finishDNSAttributionComment(zone, comment, compact)
	if err != nil {
		return err
	}
	options.comment = comment
	options.commentExplicit = true
	return nil
}

func (a *App) prepareDNSUpdateAttribution(zone zoneRef, options *dnsWriteOptions, existing map[string]any) error {
	actor, err := a.currentDNSAttributionIdentity()
	if err != nil {
		return err
	}
	existingComment := stringValue(existing["comment"])
	comment := existingComment
	if options.commentExplicit {
		if err := a.validateDNSExplicitAttributionComment(zone, options.comment); err != nil {
			return err
		}
		comment = dnsReplaceCommentPreservingAttribution(existingComment, options.comment)
	}
	comment, compact, err := a.prepareDNSAttributionComment(zone, comment)
	if err != nil {
		return err
	}
	comment = dnsCreditEditor(comment, actor, compact)
	comment, err = a.finishDNSAttributionComment(zone, comment, compact)
	if err != nil {
		return err
	}
	options.comment = comment
	options.commentExplicit = true
	return nil
}

func dnsCreditEditor(comment string, actor dnsAttributionIdentity, compact bool) string {
	if !dnsCommentHasAttribution(comment, []dnsAttributionRole{dnsAttributionAdded, dnsAttributionRequested, dnsAttributionEdited}, actor.Email) {
		if compact {
			return appendDNSCompactCommentSegment(comment, dnsCompactAttributionSegment(dnsAttributionEdited, actor))
		}
		return appendDNSCommentSegment(comment, dnsAttributionSegment(dnsAttributionEdited, actor))
	}
	return comment
}

func dnsCreateMetadataMatches(record map[string]any, options dnsWriteOptions) bool {
	if !dnsIsAddressType(options.recordType) {
		proxied, ok := record["proxied"].(bool)
		if !ok || proxied != options.proxied {
			return false
		}
	}
	ttl, ok := parseJSONNumber(record["ttl"])
	if !ok || ttl != float64(options.ttl) {
		return false
	}
	if stringValue(record["comment"]) != options.comment {
		return false
	}
	return dnsStringMultisetsEqual(dnsRecordTagValues(record), options.tags)
}

func dnsRecordTagValues(record map[string]any) []string {
	switch raw := record["tags"].(type) {
	case []any:
		values := make([]string, 0, len(raw))
		for _, value := range raw {
			values = append(values, stringValue(value))
		}
		return values
	case []string:
		return append([]string(nil), raw...)
	default:
		return nil
	}
}

func dnsStringMultisetsEqual(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	counts := make(map[string]int, len(left))
	for _, value := range left {
		counts[value]++
	}
	for _, value := range right {
		if counts[value] == 0 {
			return false
		}
		counts[value]--
	}
	return true
}
