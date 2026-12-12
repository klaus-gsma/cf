package app

import (
	"bufio"
	"fmt"
	"net/mail"
	"strings"
)

const accessDefaultPolicyName = "Allow approved emails"

func buildAccessFlagDefinition(o accessOptions) (accessDefinition, error) {
	var empty accessDefinition
	name := strings.TrimSpace(o.name)
	if name == "" && o.action == "set" {
		// The caller replaces this validation placeholder with the resolved
		// application's name before submitting the update.
		name = o.ref
	}
	if !accessValidText(name) {
		return empty, failf("Access flag input requires an application name.")
	}
	if len(o.hostnames) == 0 {
		return empty, failf("Access flag input requires at least one --hostname.")
	}
	if len(o.allowEmails) == 0 {
		return empty, failf("Access flag input requires at least one --allow-email.")
	}
	destinations := make([]any, 0, len(o.hostnames))
	for _, hostname := range o.hostnames {
		destinations = append(destinations, map[string]any{"type": "public", "uri": strings.TrimSpace(hostname)})
	}
	include := make([]any, 0, len(o.allowEmails))
	seen := make(map[string]bool, len(o.allowEmails))
	for _, raw := range o.allowEmails {
		email := strings.TrimSpace(raw)
		address, err := mail.ParseAddress(email)
		if err != nil || address.Name != "" || address.Address != email || strings.ContainsAny(email, "*?") || strings.ContainsAny(raw, "\r\n") {
			return empty, failf("--allow-email requires a plain, exact email address (got %q).", raw)
		}
		if seen[email] {
			continue
		}
		seen[email] = true
		include = append(include, map[string]any{"email": map[string]any{"email": email}})
	}
	policyName := strings.TrimSpace(o.policyName)
	if policyName == "" {
		policyName = accessDefaultPolicyName
	}
	body := map[string]any{
		"name": name, "type": "self_hosted",
		"domain": strings.TrimSpace(o.hostnames[0]), "destinations": destinations,
		"policies": []any{map[string]any{"name": policyName, "decision": "allow", "include": include}},
	}
	if duration := strings.TrimSpace(o.sessionDuration); duration != "" {
		body["session_duration"] = duration
	}
	return parseAccessDefinition(compactJSON(body))
}

func (a *App) readAccessWizard(o accessOptions) (accessOptions, error) {
	reader, ok := a.in.(*bufio.Reader)
	if !ok {
		reader = bufio.NewReader(a.in)
	}
	// Keep buffered input available for the shared final confirmation.
	a.in = reader
	read := func(prompt string) (string, error) {
		fmt.Fprint(a.err, prompt)
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", failf("Access wizard input is unavailable; use flags or --file for non-interactive input.")
		}
		return strings.TrimSpace(line), nil
	}
	var err error
	o.action, o.wizard = "add", true
	if o.name, err = read("Application name: "); err != nil {
		return o, err
	}
	hostnames, err := read("Public hostnames (comma-separated, first is primary): ")
	if err != nil {
		return o, err
	}
	o.hostnames = accessWizardValues(hostnames)
	emails, err := read("Allowed email addresses (comma-separated): ")
	if err != nil {
		return o, err
	}
	o.allowEmails = accessWizardValues(emails)
	if o.policyName, err = read("Policy name [" + accessDefaultPolicyName + "]: "); err != nil {
		return o, err
	}
	if o.policyName == "" {
		o.policyName = accessDefaultPolicyName
	}
	if o.sessionDuration, err = read("Session duration (optional, for example 24h): "); err != nil {
		return o, err
	}
	return o, nil
}

func accessWizardValues(raw string) []string {
	var values []string
	for _, value := range strings.Split(raw, ",") {
		if value = strings.TrimSpace(value); value != "" {
			values = append(values, value)
		}
	}
	return values
}
