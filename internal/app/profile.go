package app

import (
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

type profileField struct {
	name     string
	maxRunes int
}

var profileWritableFields = []profileField{
	{name: "first_name", maxRunes: 60},
	{name: "last_name", maxRunes: 60},
	{name: "country", maxRunes: 30},
	{name: "telephone", maxRunes: 20},
	{name: "zipcode", maxRunes: 20},
}

const profileWritableFieldList = "first_name, last_name, country, telephone, zipcode"

func (a *App) runProfile(args []string) error {
	if len(args) == 0 {
		return a.runProfileGet(nil)
	}
	switch args[0] {
	case "get", "show":
		return a.runProfileGet(args[1:])
	case "set":
		return a.runProfileSet(args[1:])
	case "--json":
		return a.runProfileGet(args)
	default:
		return failf("Unknown profile command '%s'; expected get, show, or set.", args[0])
	}
}

func (a *App) runProfileGet(args []string) error {
	jsonOutput, err := parseProfileJSONOption("get", args)
	if err != nil {
		return err
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, a.client.base+"/user", nil)
	if err != nil {
		return err
	}
	return a.writeProfile(envelope, jsonOutput)
}

func (a *App) runProfileSet(args []string) error {
	updates := make(map[string]any)
	jsonOutput := false
	for _, argument := range args {
		if argument == "--json" {
			jsonOutput = true
			continue
		}
		if strings.HasPrefix(argument, "-") {
			return failf("Unknown profile set argument: %s", argument)
		}
		name, value, ok := strings.Cut(argument, "=")
		if !ok || name == "" {
			return failf("Invalid profile assignment '%s'; expected key=value.", argument)
		}
		field, ok := profileWritableField(name)
		if !ok {
			return failf("Profile field '%s' cannot be changed; editable fields are: %s.", name, profileWritableFieldList)
		}
		if _, exists := updates[name]; exists {
			return failf("Profile field '%s' was specified more than once.", name)
		}
		if err := validateProfileValue(field, value); err != nil {
			return err
		}
		updates[name] = value
	}
	if len(updates) == 0 {
		return failf("profile set requires at least one field=value assignment; editable fields are: %s.", profileWritableFieldList)
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPatch, a.client.base+"/user", updates)
	if err != nil {
		return err
	}
	// A profile update can change the identity used for DNS attribution. Do not
	// retain a previously cached identity if this App is reused in a test or by a
	// future multi-command caller.
	a.dnsActor = nil
	a.dnsActorErr = nil
	return a.writeProfile(envelope, jsonOutput)
}

func parseProfileJSONOption(action string, args []string) (bool, error) {
	jsonOutput := false
	for _, argument := range args {
		if argument != "--json" {
			return false, failf("Unknown profile %s argument: %s", action, argument)
		}
		jsonOutput = true
	}
	return jsonOutput, nil
}

func profileWritableField(name string) (profileField, bool) {
	for _, field := range profileWritableFields {
		if field.name == name {
			return field, true
		}
	}
	return profileField{}, false
}

func validateProfileValue(field profileField, value string) error {
	if !utf8.ValidString(value) {
		return failf("Profile field '%s' must be valid UTF-8.", field.name)
	}
	characters := utf8.RuneCountInString(value)
	if characters > field.maxRunes {
		return failf("Profile field '%s' is %d characters; Cloudflare allows at most %d.", field.name, characters, field.maxRunes)
	}
	return nil
}

func (a *App) writeProfile(envelope map[string]any, jsonOutput bool) error {
	profile, err := envelopeResultMap(envelope)
	if err != nil {
		return err
	}
	if jsonOutput {
		return writeJSON(a.out, profile, a.terminal)
	}
	name := strings.TrimSpace(strings.TrimSpace(stringValue(profile["first_name"])) + " " + strings.TrimSpace(stringValue(profile["last_name"])))
	a.println("Name: %s", safeProfileText(name))
	a.println("Email: %s", safeProfileText(stringValue(profile["email"])))
	a.println("Country: %s", safeProfileText(stringValue(profile["country"])))
	a.println("Telephone: %s", safeProfileText(stringValue(profile["telephone"])))
	a.println("Zipcode: %s", safeProfileText(stringValue(profile["zipcode"])))
	return nil
}

func safeProfileText(value string) string {
	return strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return unicode.ReplacementChar
		}
		return character
	}, value)
}
