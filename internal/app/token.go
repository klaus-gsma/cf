package app

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"text/tabwriter"
	"unicode/utf8"
)

type tokenOptions struct {
	action, account, scope, resourcesFile, expires, notBefore string
	secretFile, tokenFile                                     string
	positional, permissions                                   []string
	dryRun, jsonOutput, includeExpired                        bool
}

func parseTokenOptions(args []string) (tokenOptions, error) {
	if len(args) == 0 {
		return tokenOptions{}, failf("Use cf token --help for available commands.")
	}
	o := tokenOptions{action: args[0]}
	start := 1
	if o.action == "permissions" {
		if len(args) < 2 {
			return o, failf("Use cf token permissions list or get; see --help.")
		}
		o.action += " " + args[1]
		start++
	}
	counts := map[string]int{"create": 1, "list": 0, "get": 1, "revoke": 1, "rotate": 1, "verify": 0, "permissions list": 0, "permissions get": 1}
	expected, found := counts[o.action]
	if !found {
		return o, failf("Unknown token command %q; see cf token --help.", o.action)
	}
	seen := map[string]bool{}
	for i := start; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			o.positional = append(o.positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") {
			o.positional = append(o.positional, arg)
			continue
		}
		name, value, inline := strings.Cut(arg, "=")
		switch name {
		case "--account-id":
			name = "--account"
		case "-n":
			name = "--dry-run"
		}
		if seen[name] && name != "--permission" {
			return o, failf("%s was specified more than once.", name)
		}
		seen[name] = true
		switch name {
		case "--dry-run", "--json", "--include-expired":
			if inline {
				return o, failf("%s does not take a value.", name)
			}
			switch name {
			case "--dry-run":
				o.dryRun = true
			case "--json":
				o.jsonOutput = true
			case "--include-expired":
				o.includeExpired = true
			}
			continue
		case "--account", "--permission", "--scope", "--resources-file", "--expires", "--not-before", "--secret-file", "--token-file":
		default:
			return o, failf("Unknown token option %q.", arg)
		}
		if !inline {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return o, failf("%s requires a value.", name)
			}
			i++
			value = args[i]
		}
		if strings.TrimSpace(value) == "" {
			return o, failf("%s requires a non-empty value.", name)
		}
		switch name {
		case "--account":
			o.account = strings.TrimSpace(value)
		case "--permission":
			o.permissions = append(o.permissions, strings.TrimSpace(value))
		case "--scope":
			o.scope = value
		case "--resources-file":
			o.resourcesFile = value
		case "--expires":
			o.expires = value
		case "--not-before":
			o.notBefore = value
		case "--secret-file":
			o.secretFile = value
		case "--token-file":
			o.tokenFile = value
		}
	}
	if len(o.positional) != expected && !(o.action == "permissions list" && len(o.positional) == 1) {
		return o, failf("Incorrect arguments for cf token %s; see --help.", o.action)
	}
	for _, value := range o.positional {
		if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\r\n\x00") {
			return o, failf("Token names, IDs, and searches must be non-empty single-line values.")
		}
	}
	if o.dryRun && o.action != "create" && o.action != "rotate" && o.action != "revoke" {
		return o, failf("--dry-run applies to token create, rotate, and revoke.")
	}
	if o.includeExpired && o.action != "list" {
		return o, failf("--include-expired applies to token list.")
	}
	if o.tokenFile != "" && o.action != "verify" {
		return o, failf("--token-file applies to token verify.")
	}
	if o.secretFile != "" && o.action != "create" && o.action != "rotate" {
		return o, failf("--secret-file applies to token create and rotate.")
	}
	if o.action != "create" && (len(o.permissions) > 0 || o.scope != "" || o.resourcesFile != "" || o.expires != "" || o.notBefore != "") {
		return o, failf("Permission, scope, and expiry options apply to token create.")
	}
	if o.action == "create" {
		if utf8.RuneCountInString(o.positional[0]) > 120 {
			return o, failf("Token names cannot exceed 120 characters.")
		}
		if len(o.permissions) == 0 || (o.scope == "") == (o.resourcesFile == "") || o.scope != "" && o.scope != "account" {
			return o, failf("Use --permission <name|id> and exactly one of --scope account or --resources-file <path>.")
		}
	}
	if (o.action == "create" || o.action == "rotate") && !o.dryRun && o.secretFile == "" {
		return o, failf("--secret-file <new-path> is required to save the new token secret; use --dry-run to preview.")
	}
	if o.action == "get" || o.action == "rotate" || o.action == "revoke" {
		if !isHexID(o.positional[0]) {
			return o, failf("Use the 32-character token ID from cf token list.")
		}
		o.positional[0] = strings.ToLower(o.positional[0])
	}
	return o, nil
}

func (a *App) runToken(args []string) error {
	if len(args) == 0 || len(args) == 1 && args[0] == "permissions" {
		path := "token"
		if len(args) != 0 {
			path += " permissions"
		}
		_, err := io.WriteString(a.out, renderCommandHelp(path, helpCommandName))
		return err
	}
	o, err := parseTokenOptions(args)
	if err != nil {
		return err
	}
	if o.action == "verify" {
		return a.verifyAccountToken(o.account, o.tokenFile, o.jsonOutput)
	}
	if o.action == "create" {
		return a.runTokenCreate(o)
	}
	account, err := a.resolveAccount(a.ctx, o.account)
	if err != nil {
		return err
	}
	base := a.client.base + "/accounts/" + account.ID + "/tokens"
	switch o.action {
	case "permissions list", "permissions get":
		return a.showTokenPermissions(account, o)
	case "list":
		items, err := a.tokenList(base, o.includeExpired)
		if err != nil {
			return err
		}
		if o.jsonOutput {
			return writeJSON(a.out, map[string]any{"account_id": account.ID, "tokens": tokenMetadata(items)}, true)
		}
		w := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tNAME\tSTATUS\tEXPIRES")
		for _, item := range items {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", stringValue(item["id"]), stringValue(item["name"]), stringValue(item["status"]), stringValue(item["expires_on"]))
		}
		return w.Flush()
	default:
		item, err := a.tokenDetails(base, o.positional[0])
		if err != nil {
			return err
		}
		if o.action == "get" {
			if o.jsonOutput {
				return writeJSON(a.out, map[string]any{"account_id": account.ID, "token": tokenMetadata(item)}, true)
			}
			return writeJSON(a.out, tokenMetadata(item), true)
		}
		return a.runTokenMutation(account, o, item)
	}
}

func (a *App) tokenDetails(base, id string) (map[string]any, error) {
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, base+"/"+id, nil)
	if err != nil {
		return nil, err
	}
	item, err := envelopeResultMap(envelope)
	if err != nil {
		return nil, err
	}
	if stringValue(item["id"]) != id {
		return nil, failf("Cloudflare returned mismatched token details for %s.", id)
	}
	return item, nil
}

// Token secrets belong only in the explicitly selected secret file. Also scrub
// unexpected nested value fields before emitting API metadata.
func tokenMetadata(value any, secrets ...string) any {
	switch v := value.(type) {
	case map[string]any:
		clean := make(map[string]any, len(v))
		for key, item := range v {
			if key != "value" {
				clean[diagnosticRedactRepresentations(key, secrets...)] = tokenMetadata(item, secrets...)
			}
		}
		return clean
	case []map[string]any:
		clean := make([]any, len(v))
		for i, item := range v {
			clean[i] = tokenMetadata(item, secrets...)
		}
		return clean
	case []any:
		clean := make([]any, len(v))
		for i, item := range v {
			clean[i] = tokenMetadata(item, secrets...)
		}
		return clean
	case string:
		return diagnosticRedactRepresentations(v, secrets...)
	default:
		return value
	}
}

type tokenMutationReport struct {
	AccountID       string         `json:"account_id"`
	AccountName     string         `json:"account_name"`
	Action          string         `json:"action"`
	Stage           string         `json:"stage"`
	DryRun          bool           `json:"dry_run"`
	Request         map[string]any `json:"request,omitempty"`
	ScopeValidation string         `json:"scope_validation,omitempty"`
	Token           any            `json:"token,omitempty"`
	SecretFile      string         `json:"secret_file,omitempty"`
	Error           string         `json:"error,omitempty"`
}

func (a *App) writeTokenReport(o tokenOptions, report tokenMutationReport) error {
	if o.jsonOutput {
		return writeJSON(a.out, report, true)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Account: %s (%s)\nAction: %s\nStage: %s\n", report.AccountName, report.AccountID, report.Action, report.Stage)
	if report.DryRun {
		b.WriteString("Dry run: preview only; no token changes were submitted to Cloudflare. Cloudflare has not validated this proposed change.\n")
	}
	if report.ScopeValidation != "" {
		fmt.Fprintf(&b, "Scope validation: %s\n", report.ScopeValidation)
	}
	if report.Request != nil {
		fmt.Fprintf(&b, "Request:\n%s", indentedJSON(report.Request))
	}
	if report.Token != nil {
		fmt.Fprintf(&b, "Token:\n%s", indentedJSON(report.Token))
	}
	if report.SecretFile != "" {
		fmt.Fprintf(&b, "Secret file: %s\n", report.SecretFile)
	}
	if report.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", report.Error)
	}
	_, err := io.WriteString(a.out, b.String())
	return err
}

func (a *App) tokenMutationFailure(o tokenOptions, report tokenMutationReport, err error) error {
	report.Error = err.Error()
	if writeErr := a.writeTokenReport(o, report); writeErr != nil {
		return fmt.Errorf("%v; writing token report failed: %w", err, writeErr)
	}
	return err
}
