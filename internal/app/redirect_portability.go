package app

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

type redirectTransfer struct {
	action, source, destination, file string
	selectors                         []string
	dryRun, json                      bool
}

func parseRedirectTransfer(args []string) (redirectTransfer, error) {
	var o redirectTransfer
	if len(args) == 0 {
		return o, failf("Choose redirect export, import or copy.")
	}
	o.action = args[0]
	var operands []string
	for i := 1; i < len(args); i++ {
		arg := args[i]
		flag, _, _ := strings.Cut(arg, "=")
		switch {
		case isDryRunFlag(arg):
			o.dryRun = true
		case arg == "--json":
			o.json = true
		case flag == "--rule" || flag == "--output" && o.action == "export":
			value, err := requiredOptionValue(args, &i)
			if err != nil {
				return o, err
			}
			if flag == "--rule" {
				o.selectors = append(o.selectors, value)
			} else if o.file != "" {
				return o, failf("Specify --output only once.")
			} else {
				o.file = value
			}
		case arg == "-" || !strings.HasPrefix(arg, "-"):
			operands = append(operands, arg)
		default:
			return o, failf("Unknown redirect %s option %q.", o.action, arg)
		}
	}
	switch {
	case o.action == "export" && len(operands) == 1:
		o.source = operands[0]
	case o.action == "import" && len(operands) == 2 && strings.TrimSpace(operands[1]) != "":
		o.destination, o.file = operands[0], operands[1]
	case o.action == "copy" && len(operands) == 2:
		o.source, o.destination = operands[0], operands[1]
	default:
		return o, failf("Invalid arguments. Try %s redirect %s --help.", helpCommandName, o.action)
	}
	zones := operands
	if o.action == "import" {
		zones = operands[:1]
	}
	for _, zone := range zones {
		if !isHexID(zone) {
			if _, err := normalizeCacheHost(zone); err != nil || strings.TrimSpace(zone) != zone {
				return o, failf("Supply a zone name or ID.")
			}
		}
	}
	if o.action == "copy" && normalizeDNSName(o.source) == normalizeDNSName(o.destination) {
		return o, failf("Specify different source and destination zones.")
	}
	return o, nil
}

// Preserve evaluation order and portable rule definitions. IDs, versions and
// timestamps belong to a specific ruleset and are never submitted on import.
type redirectArchive struct {
	Format string `json:"format"`
	Zone   string `json:"zone"`
	Rules  []any  `json:"rules"`
}

const redirectArchiveFormat = "cf.single-redirects/v1"

func readRedirectArchive(path string, stdin io.Reader) (redirectArchive, error) {
	var archive redirectArchive
	reader := stdin
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return archive, fmt.Errorf("open redirect export: %w", err)
		}
		defer file.Close()
		if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
			return archive, failf("Specify a regular JSON file or - for stdin.")
		}
		reader = file
	}
	const maxBytes = 16 << 20
	data, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return archive, fmt.Errorf("read redirect export: %w", err)
	}
	if len(data) > maxBytes {
		return archive, failf("Redirect JSON exceeds the 16 MiB input limit.")
	}
	if !utf8.Valid(data) || decodeJSON(data, &archive) != nil || archive.Format != redirectArchiveFormat || archive.Rules == nil {
		return archive, failf("Expected one JSON document from cf redirect export.")
	}
	if zone, err := normalizeCacheHost(archive.Zone); err != nil || zone != archive.Zone {
		return archive, failf("The redirect export has an invalid source zone.")
	}
	for i, raw := range archive.Rules {
		rule, _ := mapValue(raw)
		if err := validatePortableRedirect(rule); err != nil {
			return archive, failf("Invalid redirect %d in export: %v", i+1, err)
		}
	}
	return archive, nil
}

// Only allow the writable fields of a Single Redirect. In particular, an
// input file must not be able to inject a position ahead of unrelated rules.
func validatePortableRedirect(rule map[string]any) error {
	expression, _ := rule["expression"].(string)
	if rule["action"] != "redirect" || strings.TrimSpace(expression) == "" || len(redirectPatch(rule)) != len(rule) {
		return failf("Expected a redirect definition containing writable fields only.")
	}
	if enabled, ok := rule["enabled"]; ok && enabled != true && enabled != false {
		return failf("Expected a boolean enabled state.")
	}
	for _, key := range []string{"ref", "description"} {
		if value, ok := rule[key]; ok {
			s, valid := value.(string)
			if !valid || (s != "" || key == "ref") && validateRedirectName(s) != nil {
				return failf("Invalid redirect %s.", key)
			}
		}
	}
	params, _ := mapValue(rule["action_parameters"])
	from, destination, _ := redirectAction(rule)
	target, _ := mapValue(from["target_url"])
	if len(params) != 1 || len(target) != 1 || validateRedirectTarget(rule) != nil {
		return failf("Expected one redirect target and a valid status and query setting.")
	}
	for key := range from {
		if key != "status_code" && key != "target_url" && key != "preserve_query_string" {
			return failf("Unsupported redirect parameter %q.", key)
		}
	}
	if utf8.RuneCountInString(expression) > 4096 || utf8.RuneCountInString(stringValue(target["expression"])) > 4096 {
		return failf("Redirect expressions must fit in 4096 characters.")
	}
	if destination != "" {
		if strings.HasPrefix(destination, "/") && !strings.HasPrefix(destination, "//") {
			destination = "https://example.com" + destination
		}
		if _, err := parseRedirectURL(destination, false); err != nil {
			return failf("Use an absolute HTTP(S) target or a path beginning with /.")
		}
	}
	return nil
}

func (a *App) redirectTransferRules(zone zoneRef) (string, []any, error) {
	env, missing, err := a.readRedirectRules(zone)
	if err != nil || missing {
		return "", nil, err
	}
	return redirectRuleset(env)
}

func (a *App) runRedirectPortability(args []string) error {
	o, err := parseRedirectTransfer(args)
	if err != nil {
		return err
	}
	var archive redirectArchive
	var source zoneRef
	if o.action == "import" {
		archive, err = readRedirectArchive(o.file, a.in)
	} else {
		source, err = a.resolveRedirectScope(o.source)
		if err != nil {
			return err
		}
		archive.Format, archive.Zone = redirectArchiveFormat, normalizeDNSName(source.Name)
		_, archive.Rules, err = a.redirectTransferRules(source)
	}
	if err != nil {
		return err
	}

	// Filtering must never reorder rules, even if selectors are reversed.
	selected := make(map[int]bool)
	for _, selector := range o.selectors {
		index, err := redirectRuleIndex(archive.Rules, selector, archive.Zone)
		if err != nil {
			return err
		}
		selected[index] = true
	}
	bodies := make([]any, 0, len(archive.Rules))
	for i, raw := range archive.Rules {
		if len(selected) > 0 && !selected[i] {
			continue
		}
		rule := raw.(map[string]any)
		body := redirectPatch(rule)
		if body["ref"] == rule["id"] || body["ref"] == "" {
			delete(body, "ref")
		}
		if o.action != "import" {
			if err := validatePortableRedirect(body); err != nil {
				return failf("Cannot transfer redirect %d: %v", i+1, err)
			}
		}
		bodies = append(bodies, body)
	}
	archive.Rules = bodies
	if o.action == "export" {
		if o.file == "" || o.file == "-" || o.dryRun {
			return writeJSON(a.out, archive, a.terminal)
		}
		if err := writeAtomicFile(o.file, 0o600, func(w io.Writer) error { return writeJSON(w, archive, true) }); err != nil {
			return fmt.Errorf("save redirect export: %w", err)
		}
		if o.json {
			return writeJSON(a.out, map[string]any{"zone": archive.Zone, "output": o.file, "count": len(bodies)}, a.terminal)
		}
		a.println("Exported %d redirects from %s to %s.", len(bodies), archive.Zone, o.file)
		return nil
	}

	zone, err := a.resolveRedirectScope(o.destination)
	if err != nil {
		return err
	}
	if source.ID == zone.ID {
		return failf("Specify different source and destination zones.")
	}
	zone.Name = normalizeDNSName(zone.Name)
	return a.applyRedirectArchive(zone, archive, o)
}
