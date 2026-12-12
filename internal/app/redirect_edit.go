package app

import (
	"fmt"
	"io"
	"maps"
	"strconv"
	"strings"
)

type redirectEdit struct {
	redirectSubdomainEdit
	destination   string
	status        int
	preserveQuery *bool
}

func (e redirectEdit) specified() bool {
	return len(e.add)+len(e.remove) > 0 || e.destination != "" || e.status != 0 || e.preserveQuery != nil
}

func (e *redirectEdit) parseFlag(args []string, i *int) error {
	arg := args[*i]
	flag, _, _ := strings.Cut(arg, "=")
	switch flag {
	case "--add-subdomain", "--add-subdomains", "--remove-subdomain", "--remove-subdomains":
		names, err := redirectSubdomainValues(args, i, flag)
		if err != nil {
			return err
		}
		if strings.HasPrefix(flag, "--add-") {
			e.add = append(e.add, names...)
		} else {
			e.remove = append(e.remove, names...)
		}
	case "--destination":
		if e.destination != "" {
			return failf("Specify --destination only once.")
		}
		value, err := requiredOptionValue(args, i)
		if err != nil {
			return err
		}
		// Check syntax before looking up the zone. Resolve relative hostnames
		// and validate capture references against the selected rule later.
		if _, err := parseRedirectURL(value, false); err != nil {
			if _, err := parseRedirectEndpoint(value, "example.invalid", false); err != nil {
				return err
			}
		}
		e.destination = value
	case "--status-code":
		if e.status != 0 {
			return failf("Specify --status-code only once.")
		}
		value, err := requiredOptionValue(args, i)
		if err != nil {
			return err
		}
		switch value {
		case "301", "302", "307", "308":
			e.status, _ = strconv.Atoi(value)
		default:
			return failf("Use --status-code 301, 302, 307 or 308.")
		}
	case "--preserve-query-string", "--no-preserve-query-string":
		if arg != flag || e.preserveQuery != nil {
			return failf("Specify --preserve-query-string or --no-preserve-query-string once, without a value.")
		}
		preserve := flag == "--preserve-query-string"
		e.preserveQuery = &preserve
	default:
		return failf("Unknown redirect update option %q.", arg)
	}
	return nil
}

func (e redirectEdit) target(zone string, match redirectSourceMatch) (map[string]any, error) {
	if match.pattern != nil {
		o := redirectOptions{redirectSpec: redirectSpec{destination: e.destination}}
		if err := o.buildPatternDestination(zone, match.pattern); err != nil {
			return nil, err
		}
		if o.targetExpression != "" {
			return map[string]any{"expression": o.targetExpression}, nil
		}
		return map[string]any{"value": o.destination}, nil
	}
	// An exact URL, prefix or custom filter has no path captures.
	value := e.destination
	if _, err := parseRedirectURL(value, false); err != nil {
		dst, err := parseRedirectEndpoint(value, zone, false)
		if err != nil {
			return nil, err
		}
		value = dst.String()
	}
	if strings.Contains(e.destination, "${") || strings.Contains(strings.SplitN(value, "?", 2)[0], "*") {
		return nil, failf("A destination capture requires a recognized source wildcard.")
	}
	return map[string]any{"value": value}, nil
}

func (e redirectEdit) apply(zone string, body map[string]any) error {
	generated := body["description"] == redirectEditName(body)
	if len(e.add)+len(e.remove) != 0 {
		if err := e.redirectSubdomainEdit.apply(zone, body); err != nil {
			return err
		}
	}
	// redirectPatch shares nested maps with the rule used for confirmation.
	// Clone only the maps we edit so unmodified fields survive the full PATCH.
	parameters, _ := mapValue(body["action_parameters"])
	parameters = maps.Clone(parameters)
	from, _, _ := redirectAction(body)
	from = maps.Clone(from)
	if e.destination != "" {
		target, err := e.target(zone, parseRedirectMatch(stringValue(body["expression"])))
		if err != nil {
			return err
		}
		from["target_url"] = target
	}
	if e.status != 0 {
		from["status_code"] = e.status
	}
	if e.preserveQuery != nil {
		from["preserve_query_string"] = *e.preserveQuery
	}
	parameters["from_value"] = from
	body["action_parameters"] = parameters
	if generated {
		body["description"] = redirectEditName(body)
	}
	return nil
}

// Keep references and custom names stable. A generated name follows changes
// to the source, destination and HTTP status just as it would on creation.
func redirectEditName(rule map[string]any) string {
	source, destination := redirectSummaryURLs(rule)
	match := parseRedirectMatch(stringValue(rule["expression"]))
	if len(match.exact) > 0 {
		source = match.exact[0]
	} else if len(match.prefixes) > 0 {
		source = match.prefixes[0]
	}
	from, _, _ := redirectAction(rule)
	return redirectSpec{source: source, destination: destination, status: redirectStatus(from), match: match}.description()
}

func reportRedirectEdit(report, before, after map[string]any) {
	for prefix, rule := range map[string]map[string]any{"": before, "new_": after} {
		report[prefix+"source"], report[prefix+"destination"] = redirectSummaryURLs(rule)
		from, _, preserve := redirectAction(rule)
		report[prefix+"status_code"], report[prefix+"preserve_query_string"] = redirectStatus(from), preserve
	}
}

func printRedirectEdit(w io.Writer, rule map[string]any, label string) error {
	source, destination := redirectSummaryURLs(rule)
	from, _, preserve := redirectAction(rule)
	query := "drop query"
	if preserve {
		query = "keep query"
	}
	_, err := fmt.Fprintf(w, "%s: %s\nTarget: %s (HTTP %d, %s)\n", label, safeProfileText(source), safeProfileText(destination), redirectStatus(from), query)
	return err
}
