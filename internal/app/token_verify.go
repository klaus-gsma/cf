package app

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type accountTokenVerification struct {
	AccountID string `json:"account_id"`
	ID        string `json:"id"`
	Status    string `json:"status"`
	ExpiresOn string `json:"expires_on,omitempty"`
	NotBefore string `json:"not_before,omitempty"`
}

// A successful API request can describe an inactive token. Both verification
// endpoints report the same statuses, and only active means verification passed.
func tokenVerificationStatus(result map[string]any) (string, error) {
	status, _ := result["status"].(string)
	switch status {
	case "active", "disabled", "expired":
		return status, nil
	default:
		return "", failf("Cloudflare returned an invalid token verification status.")
	}
}

// Verify account-owned tokens at their own endpoint. A file credential is used
// only for this request, so it cannot replace the application's management token.
func (a *App) verifyAccountToken(accountHint, tokenFile string, jsonOutput bool) error {
	client := *a.client
	var account accountRef
	if tokenFile != "" {
		accountID := strings.TrimSpace(accountHint)
		if accountID == "" {
			accountID = a.env.Get("CF_ACCOUNT_ID")
		}
		if !isHexID(accountID) {
			return failf("Verification with --token-file requires --account <account-id> or CF_ACCOUNT_ID containing a 32-character account ID; account names require account-listing access.")
		}
		value, err := readTokenSecretFile(tokenFile)
		if err != nil {
			return err
		}
		account = accountRef{ID: accountID, Name: accountID}
		client.auth = authConfig{mode: authToken, token: value, headers: []header{{Name: "Authorization", Value: "Bearer " + value}}}
	} else {
		if a.auth.mode != authToken {
			return failf("Account token verification requires API Token authentication or --token-file; Global API Key authentication is not supported by this endpoint.")
		}
		var err error
		account, err = a.resolveAccount(a.ctx, accountHint)
		if err != nil {
			return err
		}
		client.auth = a.auth
	}

	envelope, err := client.requestJSON(a.ctx, http.MethodGet, client.base+"/accounts/"+account.ID+"/tokens/verify", nil)
	if err != nil {
		return err
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return err
	}
	status, err := tokenVerificationStatus(result)
	if err != nil {
		return err
	}
	report := accountTokenVerification{AccountID: account.ID, ID: stringValue(result["id"]), Status: status}
	if !isHexID(report.ID) {
		return failf("Cloudflare returned an invalid account token verification ID.")
	}
	// Copy only documented, validated metadata. Never print the API envelope or
	// any unexpected secret field, even when --json is requested.
	for field, destination := range map[string]*string{"expires_on": &report.ExpiresOn, "not_before": &report.NotBefore} {
		raw, present := result[field]
		if !present || raw == nil {
			continue
		}
		value, ok := raw.(string)
		parsed, err := time.Parse(time.RFC3339, value)
		if !ok || err != nil {
			return failf("Cloudflare returned an invalid %s in account token verification.", field)
		}
		*destination = parsed.UTC().Format(time.RFC3339Nano)
	}
	if jsonOutput {
		if err := writeJSON(a.out, report, true); err != nil {
			return err
		}
	} else {
		line := fmt.Sprintf("Account API token: %s  id=%s  account=%s", report.Status, report.ID, report.AccountID)
		if report.ExpiresOn != "" {
			line += "  expires=" + report.ExpiresOn
		}
		if report.NotBefore != "" {
			line += "  not-before=" + report.NotBefore
		}
		if _, err := fmt.Fprintln(a.out, line); err != nil {
			return err
		}
	}
	if report.Status != "active" {
		return failf("Account API token is %s.", report.Status)
	}
	return nil
}
