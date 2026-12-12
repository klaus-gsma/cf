package app

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func readTokenResources(path string) (map[string]any, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect token resources file: %w", err)
	}
	const maxResourceBytes = 1 << 20
	if !info.Mode().IsRegular() || info.Size() > maxResourceBytes {
		return nil, failf("--resources-file must name a regular JSON file no larger than 1 MiB.")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open token resources file: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxResourceBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read token resources file: %w", err)
	}
	if len(data) > maxResourceBytes {
		return nil, failf("Token resources JSON exceeds 1 MiB.")
	}
	var resources map[string]any
	if err := decodeJSON(data, &resources); err != nil || len(resources) == 0 {
		return nil, failf("--resources-file must contain one non-empty JSON resources object.")
	}
	validText := func(value string) bool {
		return strings.TrimSpace(value) != "" && !strings.ContainsAny(value, "\r\n\x00")
	}
	// Cloudflare's schema permits either string values or one level of nested
	// string maps. Validate that shape without inventing resource namespaces or
	// claiming to validate server-side authorization semantics.
	kind := ""
	for key, raw := range resources {
		if !validText(key) {
			return nil, failf("Token resources must have non-empty, single-line names.")
		}
		switch value := raw.(type) {
		case string:
			if kind == "nested" || !validText(value) {
				return nil, failf("Token resources must contain string values or nested string maps, without mixing the two forms.")
			}
			kind = "string"
		case map[string]any:
			if kind == "string" || len(value) == 0 {
				return nil, failf("Token resources must contain non-empty nested string maps, without mixing resource forms.")
			}
			kind = "nested"
			for child, leaf := range value {
				text, ok := leaf.(string)
				if !ok || !validText(child) || !validText(text) {
					return nil, failf("Nested token resources must contain non-empty string names and values.")
				}
			}
		default:
			return nil, failf("Token resources must contain strings or nested string maps.")
		}
	}
	return resources, nil
}

func (a *App) tokenCreateTimes(o tokenOptions) (map[string]any, error) {
	body := map[string]any{}
	now := time.Now()
	if a.now != nil {
		now = a.now()
	}
	var expires, notBefore time.Time
	for flag, raw := range map[string]string{"--expires": o.expires, "--not-before": o.notBefore} {
		if raw == "" {
			continue
		}
		value, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return nil, failf("%s requires an RFC3339 timestamp, for example 2027-01-01T00:00:00Z.", flag)
		}
		if flag == "--expires" {
			expires = value
			if !expires.After(now) {
				return nil, failf("--expires must be in the future.")
			}
			body["expires_on"] = value.UTC().Format(time.RFC3339Nano)
		} else {
			notBefore = value
			body["not_before"] = value.UTC().Format(time.RFC3339Nano)
		}
	}
	if !expires.IsZero() && !notBefore.IsZero() && !expires.After(notBefore) {
		return nil, failf("--expires must be later than --not-before.")
	}
	return body, nil
}

func (a *App) runTokenCreate(o tokenOptions) error {
	body, err := a.tokenCreateTimes(o)
	if err != nil {
		return err
	}
	var resources map[string]any
	if o.resourcesFile != "" {
		resources, err = readTokenResources(o.resourcesFile)
		if err != nil {
			return err
		}
	}
	account, err := a.resolveAccount(a.ctx, o.account)
	if err != nil {
		return err
	}
	base := a.client.base + "/accounts/" + account.ID + "/tokens"
	catalog, err := a.tokenPermissionCatalog(account.ID)
	if err != nil {
		return err
	}
	permissions := []map[string]string{}
	seen := map[string]bool{}
	for _, hint := range o.permissions {
		permission, err := tokenFindPermission(catalog, hint)
		if err != nil {
			return err
		}
		if selectable, ok := permission["is_selectable"].(bool); ok && !selectable {
			return failf("Token permission %s is not selectable by the current credential.", stringValue(permission["name"]))
		}
		if value := permission["is_selectable"]; value != nil {
			if _, ok := value.(bool); !ok {
				return failf("Cloudflare returned invalid selectability metadata for token permission %s.", stringValue(permission["name"]))
			}
		}
		if o.scope == "account" {
			compatible := false
			for _, scope := range tokenPermissionScopes(permission) {
				compatible = compatible || scope == "com.cloudflare.api.account"
			}
			if !compatible {
				return failf("Token permission %s does not declare account scope; inspect cf token permissions get before selecting an explicit resource scope.", stringValue(permission["name"]))
			}
		}
		id := stringValue(permission["id"])
		if !seen[strings.ToLower(id)] {
			permissions = append(permissions, map[string]string{"id": id})
			seen[strings.ToLower(id)] = true
		}
	}
	scopeValidation := "explicit resources: JSON shape only; Cloudflare validates scope semantics"
	if o.scope == "account" {
		resources = map[string]any{"com.cloudflare.api.account." + account.ID: "*"}
		scopeValidation = "selected account and account-compatible token permissions"
	}
	body["name"] = o.positional[0]
	body["policies"] = []any{map[string]any{"effect": "allow", "permission_groups": permissions, "resources": resources}}
	existing, err := a.tokenList(base, true)
	if err != nil {
		return err
	}
	for _, item := range existing {
		if strings.EqualFold(stringValue(item["name"]), o.positional[0]) {
			return failf("Token %q already exists (%s, %s); inspect it before creating another.", o.positional[0], stringValue(item["id"]), stringValue(item["status"]))
		}
	}
	report := tokenMutationReport{AccountID: account.ID, AccountName: account.Name, Action: "create", Stage: "planned", DryRun: o.dryRun, Request: body, ScopeValidation: scopeValidation}
	if o.dryRun {
		return a.writeTokenReport(o, report)
	}
	sink, err := prepareTokenSecretFile(o.secretFile)
	if err != nil {
		return err
	}
	defer sink.Abort()
	// A lost response may still have created the token. Never retry a mutation.
	envelope, err := a.client.requestJSON(a.ctx, http.MethodPost, base, body)
	if err != nil {
		report.Stage = "unknown"
		return a.tokenMutationFailure(o, report, failf("Token creation failed; inspect account tokens before retrying: %v", err))
	}
	report.Stage = "partial"
	item, err := envelopeResultMap(envelope)
	if err != nil {
		return a.tokenMutationFailure(o, report, failf("Cloudflare returned an invalid creation response; inspect account tokens before retrying."))
	}
	secret, _ := item["value"].(string)
	// Do not echo a returned secret if malformed metadata also includes it in
	// another field. The normal value field is removed in all metadata output.
	report.Token = tokenMetadata(item, secret)
	id := stringValue(item["id"])
	if !isHexID(id) {
		id = "(unknown ID)"
	}
	if err := sink.Save(secret); err != nil {
		report.SecretFile = o.secretFile
		return a.tokenMutationFailure(o, report, failf("Token %s was created but its secret could not be saved: %v", id, err))
	}
	report.SecretFile = o.secretFile
	// Preserve a successfully returned secret even if optional token metadata is
	// missing or inconsistent. The report remains partial instead of losing it.
	if !isHexID(stringValue(item["id"])) || item["name"] != nil && stringValue(item["name"]) != o.positional[0] {
		return a.tokenMutationFailure(o, report, failf("Token creation returned incomplete or mismatched metadata; its secret was saved, but inspect account tokens before retrying."))
	}
	report.Stage = "complete"
	return a.writeTokenReport(o, report)
}

func (a *App) runTokenMutation(account accountRef, o tokenOptions, item map[string]any) error {
	id := o.positional[0]
	if o.action == "rotate" && !o.dryRun {
		// A roll returns only the replacement secret. Even if the response is
		// lost, the old suffix and modification time may already be stale.
		name, _ := item["name"].(string)
		item = map[string]any{"id": id}
		if name != "" {
			item["name"] = name
		}
	}
	report := tokenMutationReport{AccountID: account.ID, AccountName: account.Name, Action: o.action, Stage: "planned", DryRun: o.dryRun, Token: tokenMetadata(item)}
	if o.dryRun {
		return a.writeTokenReport(o, report)
	}
	var sink *tokenSecretFile
	var err error
	if o.action == "rotate" {
		sink, err = prepareTokenSecretFile(o.secretFile)
		if err != nil {
			return err
		}
		defer sink.Abort()
	}
	endpoint := a.client.base + "/accounts/" + account.ID + "/tokens/" + id
	method := http.MethodDelete
	if o.action == "rotate" {
		method, endpoint = http.MethodPut, endpoint+"/value"
	}
	envelope, err := a.client.requestJSON(a.ctx, method, endpoint, nil)
	if err != nil {
		report.Stage = "unknown"
		return a.tokenMutationFailure(o, report, failf("Token %s %s failed; inspect its current state before retrying: %v", id, o.action, err))
	}
	if o.action == "rotate" {
		report.Stage = "partial"
		report.SecretFile = o.secretFile
		secret, _ := envelope["result"].(string)
		if err := sink.Save(secret); err != nil {
			return a.tokenMutationFailure(o, report, failf("Token %s was rotated but its new secret could not be saved: %v", id, err))
		}
	} else {
		result, err := envelopeResultMap(envelope)
		if err != nil || stringValue(result["id"]) != id {
			report.Stage = "unknown"
			return a.tokenMutationFailure(o, report, failf("Cloudflare returned an unexpected revoke response for token %s; inspect account tokens before retrying.", id))
		}
		report.Token = map[string]any{"id": id, "name": item["name"], "status": "revoked"}
	}
	report.Stage = "complete"
	return a.writeTokenReport(o, report)
}
