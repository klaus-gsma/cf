package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var methodPattern = regexp.MustCompile(`^[A-Z]+$`)

type apiOptions struct {
	method         string
	endpoint       string
	queries        []string
	headers        []header
	forms          []string
	bodyKind       string
	bodyValue      string
	body           []byte
	bodyPath       string
	bodyCleanup    func()
	account        string
	zone           string
	retries        int
	retriesSet     bool
	resultOnly     bool
	jqFilter       string
	paginate       bool
	maxPages       int
	maxPagesSet    bool
	includeHeaders bool
	output         string
	dryRun         bool
	hasContentType bool
}

func (a *App) runAuth(args []string) error {
	if len(args) == 0 || args[0] != "verify" {
		return failf("Unknown auth command '%s'.", firstOr(args, "<missing>"))
	}
	o, err := parseAuthVerifyOptions(args[1:])
	if err != nil {
		return err
	}
	if o.accountSet || o.tokenFile != "" {
		return a.verifyAccountToken(o.account, o.tokenFile, o.jsonOutput)
	}
	endpoint := a.client.base + "/user/tokens/verify"
	if a.auth.mode == authGlobalKey {
		endpoint = a.client.base + "/user"
	}
	envelope, err := a.client.requestJSON(a.ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	result, err := envelopeResultMap(envelope)
	if err != nil {
		return err
	}
	if a.auth.mode == authGlobalKey {
		if o.jsonOutput {
			return writeJSON(a.out, envelope, a.terminal)
		}
		a.println("Global API Key: active  user=%s  id=%s", stringValue(result["email"]), stringValue(result["id"]))
		return nil
	}
	status, err := tokenVerificationStatus(result)
	if err != nil {
		return err
	}
	if o.jsonOutput {
		if err := writeJSON(a.out, envelope, a.terminal); err != nil {
			return err
		}
	} else {
		line := fmt.Sprintf("API token: %s  id=%s", status, stringValue(result["id"]))
		if expires := stringValue(result["expires_on"]); expires != "" {
			line += "  expires=" + expires
		}
		if _, err := fmt.Fprintln(a.out, line); err != nil {
			return err
		}
	}
	if status != "active" {
		return failf("API token is %s.", status)
	}
	return nil
}

func firstOr(values []string, fallback string) string {
	if len(values) == 0 || values[0] == "" {
		return fallback
	}
	return values[0]
}

func (a *App) runAPI(args []string) error {
	options, err := a.parseAPIOptions(args)
	if err != nil {
		return err
	}
	if err := a.prepareAPIOptions(&options); err != nil {
		return err
	}
	if options.bodyCleanup != nil {
		defer options.bodyCleanup()
	}
	if options.dryRun {
		fmt.Fprintf(a.out, "%s %s\n", options.method, diagnosticURL(options.endpoint))
		for _, h := range a.auth.redactedHeaders() {
			fmt.Fprintf(a.out, "%s: %s\n", h.Name, h.Value)
		}
		for _, h := range options.headers {
			h = diagnosticHeader(h)
			fmt.Fprintf(a.out, "%s: %s\n", h.Name, h.Value)
		}
		if options.bodyKind != "" {
			fmt.Fprintf(a.out, "Body: %s\n", options.bodyKind)
		}
		return nil
	}
	if options.paginate {
		return a.runAPIPagination(options)
	}
	return a.runAPISingle(options)
}

func apiScopeFlag(arg string) string {
	flag, _, _ := strings.Cut(arg, "=")
	switch flag {
	case "--account", "--account-id":
		return "--account"
	case "--zone", "--zone-id":
		return "--zone"
	}
	return ""
}

func (a *App) parseAPIOptions(args []string) (apiOptions, error) {
	// Keep explicit scope separate from defaults until we know which
	// placeholders the endpoint uses.
	options := apiOptions{maxPages: 1000}
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return options, plainExitf(1, "%s", strings.TrimSuffix(apiUsageText, "\n"))
	}
	first := strings.ToUpper(args[0])
	if isPositionalMethod(first) {
		options.method = first
		args = args[1:]
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return options, failf("Missing API endpoint after method.")
		}
	}
	options.endpoint = args[0]
	args = args[1:]
	methodPosition := options.method != ""
	for len(args) > 0 {
		arg := args[0]
		if flag := apiScopeFlag(arg); flag != "" {
			dest := &options.account
			if flag == "--zone" {
				dest = &options.zone
			}
			if *dest != "" {
				return options, failf("Specify %s only once.", flag)
			}
			index := 0
			v, err := requiredOptionValue(args, &index)
			if err != nil {
				return options, err
			}
			*dest = v
			args = args[index+1:]
			continue
		}
		args = args[1:]
		value := func(option string) (string, error) {
			if len(args) == 0 || args[0] == "--dry-run" || apiScopeFlag(args[0]) != "" {
				return "", failf("%s requires a value.", option)
			}
			result := args[0]
			args = args[1:]
			return result, nil
		}
		switch {
		case arg == "-X" || arg == "--method":
			if methodPosition || options.method != "" {
				return options, failf("Specify the API method only once.")
			}
			v, err := value(arg)
			if err != nil {
				return options, err
			}
			options.method = strings.ToUpper(v)
		case strings.HasPrefix(arg, "--method="):
			if methodPosition || options.method != "" {
				return options, failf("Specify the API method only once.")
			}
			options.method = strings.ToUpper(strings.TrimPrefix(arg, "--method="))
		case arg == "-q" || arg == "--query":
			v, err := value(arg)
			if err != nil {
				return options, err
			}
			options.queries = append(options.queries, v)
		case strings.HasPrefix(arg, "--query="):
			options.queries = append(options.queries, strings.TrimPrefix(arg, "--query="))
		case arg == "-d" || arg == "--data":
			if options.bodyKind != "" {
				return options, failf("Use only one of --data, --data-binary, or --form.")
			}
			v, err := value(arg)
			if err != nil {
				return options, err
			}
			options.bodyKind, options.bodyValue = "json", v
		case strings.HasPrefix(arg, "--data="):
			if options.bodyKind != "" {
				return options, failf("Use only one of --data, --data-binary, or --form.")
			}
			options.bodyKind, options.bodyValue = "json", strings.TrimPrefix(arg, "--data=")
		case arg == "--data-binary":
			if options.bodyKind != "" {
				return options, failf("Use only one of --data, --data-binary, or --form.")
			}
			v, err := value(arg)
			if err != nil {
				return options, err
			}
			options.bodyKind, options.bodyValue = "binary", v
		case strings.HasPrefix(arg, "--data-binary="):
			if options.bodyKind != "" {
				return options, failf("Use only one of --data, --data-binary, or --form.")
			}
			options.bodyKind, options.bodyValue = "binary", strings.TrimPrefix(arg, "--data-binary=")
		case arg == "-F" || arg == "--form":
			if options.bodyKind != "" && options.bodyKind != "form" {
				return options, failf("Use only one of --data, --data-binary, or --form.")
			}
			v, err := value(arg)
			if err != nil {
				return options, err
			}
			options.bodyKind = "form"
			options.forms = append(options.forms, v)
		case strings.HasPrefix(arg, "--form="):
			if options.bodyKind != "" && options.bodyKind != "form" {
				return options, failf("Use only one of --data, --data-binary, or --form.")
			}
			options.bodyKind = "form"
			options.forms = append(options.forms, strings.TrimPrefix(arg, "--form="))
		case arg == "-H" || arg == "--header":
			v, err := value(arg)
			if err != nil {
				return options, err
			}
			h, err := parseUserHeader(v)
			if err != nil {
				return options, err
			}
			options.headers = append(options.headers, h)
		case strings.HasPrefix(arg, "--header="):
			h, err := parseUserHeader(strings.TrimPrefix(arg, "--header="))
			if err != nil {
				return options, err
			}
			options.headers = append(options.headers, h)
		case arg == "--retry":
			v, err := value(arg)
			if err != nil {
				return options, err
			}
			options.retries, err = parseNonnegative(v, "--retry and CF_API_RETRIES")
			if err != nil {
				return options, err
			}
			options.retriesSet = true
		case strings.HasPrefix(arg, "--retry="):
			var err error
			options.retries, err = parseNonnegative(strings.TrimPrefix(arg, "--retry="), "--retry and CF_API_RETRIES")
			if err != nil {
				return options, err
			}
			options.retriesSet = true
		case arg == "--result":
			options.resultOnly = true
		case arg == "--jq":
			v, err := value(arg)
			if err != nil {
				return options, err
			}
			options.jqFilter = v
		case strings.HasPrefix(arg, "--jq="):
			options.jqFilter = strings.TrimPrefix(arg, "--jq=")
		case arg == "--paginate":
			options.paginate = true
		case arg == "--max-pages":
			v, err := value(arg)
			if err != nil {
				return options, err
			}
			options.maxPages, err = parsePositive(v, "--max-pages")
			if err != nil {
				return options, err
			}
			options.maxPagesSet = true
		case strings.HasPrefix(arg, "--max-pages="):
			var err error
			options.maxPages, err = parsePositive(strings.TrimPrefix(arg, "--max-pages="), "--max-pages")
			if err != nil {
				return options, err
			}
			options.maxPagesSet = true
		case arg == "-i" || arg == "--include":
			options.includeHeaders = true
		case arg == "-o" || arg == "--output":
			v, err := value(arg)
			if err != nil {
				return options, err
			}
			options.output = v
		case strings.HasPrefix(arg, "--output="):
			options.output = strings.TrimPrefix(arg, "--output=")
		case arg == "--dry-run":
			options.dryRun = true
		case arg == "--":
			if len(args) > 0 {
				return options, failf("Unexpected positional argument: %s", args[0])
			}
		case strings.HasPrefix(arg, "--"):
			return options, failf("Unknown API argument: %s", arg)
		default:
			return options, failf("Unexpected positional argument: %s", arg)
		}
	}
	return options, nil
}

func isPositionalMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func parseUserHeader(raw string) (header, error) {
	if strings.ContainsAny(raw, "\r\n") {
		return header{}, failf("Invalid request header.")
	}
	name, value, ok := strings.Cut(raw, ":")
	name = strings.TrimSpace(name)
	if !ok || !validHTTPHeaderName(name) {
		return header{}, failf("Invalid request header.")
	}
	switch strings.ToLower(name) {
	case "authorization", "x-auth-email", "x-auth-key", "host":
		return header{}, failf("The %s header is managed by cf and cannot be overridden.", name)
	}
	return header{Name: name, Value: strings.TrimSpace(value)}, nil
}

func validHTTPHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for index := 0; index < len(name); index++ {
		character := name[index]
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' {
			continue
		}
		switch character {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func parseNonnegative(raw, label string) (int, error) {
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 0, failf("%s must be non-negative integers.", label)
	}
	return value, nil
}

func parsePositive(raw, label string) (int, error) {
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 {
		return 0, failf("%s must be a positive integer.", label)
	}
	return value, nil
}

func (a *App) prepareAPIOptions(options *apiOptions) error {
	if options.method == "" {
		if options.bodyKind != "" {
			options.method = http.MethodPost
		} else {
			options.method = http.MethodGet
		}
	}
	if !methodPattern.MatchString(options.method) {
		return failf("Invalid HTTP method: %s", options.method)
	}
	if !options.retriesSet {
		if configured := a.env.Get("CF_API_RETRIES"); configured != "" {
			value, err := parseNonnegative(configured, "--retry and CF_API_RETRIES")
			if err != nil {
				return err
			}
			options.retries, options.retriesSet = value, true
		} else if options.method == http.MethodGet || options.method == http.MethodHead || options.method == http.MethodOptions {
			options.retries = 2
		}
	}
	if options.retries > maxAPIRetries {
		return failf("--retry and CF_API_RETRIES cannot exceed %d.", maxAPIRetries)
	}
	if options.resultOnly && options.jqFilter != "" {
		return failf("Use either --result or --jq, not both.")
	}
	if options.output != "" && (options.resultOnly || options.jqFilter != "" || options.paginate) {
		return failf("--output cannot be combined with --result, --jq, or --paginate.")
	}
	if options.paginate {
		if options.method != http.MethodGet {
			return failf("--paginate only supports GET requests.")
		}
		if options.bodyKind != "" {
			return failf("--paginate cannot be combined with a request body.")
		}
		if options.includeHeaders {
			return failf("--include cannot be combined with --paginate.")
		}
	} else if options.maxPagesSet {
		return failf("--max-pages requires --paginate.")
	}
	for _, h := range options.headers {
		if strings.EqualFold(h.Name, "Content-Type") {
			options.hasContentType = true
		}
	}
	endpoint, err := a.resolveAPIEndpoint(options)
	if err != nil {
		return err
	}
	for _, query := range options.queries {
		name, value, ok := strings.Cut(query, "=")
		if !ok {
			return failf("Query parameters must use name=value.")
		}
		if name == "" {
			return failf("Query parameter names must not be empty.")
		}
		endpoint = appendQuery(endpoint, name, value)
	}
	if options.paginate && hasPageOrCursor(endpoint) {
		return failf("Do not provide page or cursor in the endpoint when using --paginate.")
	}
	options.endpoint = endpoint
	if a.auth.mode == authGlobalKey && options.method == http.MethodGet && strings.TrimSuffix(strings.SplitN(endpoint, "?", 2)[0], "/") == a.client.base+"/user/tokens/verify" {
		return failf("/user/tokens/verify accepts API Token authentication only. Global API Key authentication is configured; use 'cf auth verify' or 'cf api /user --result'.")
	}
	if options.dryRun {
		return nil
	}
	if options.bodyKind == "json" || options.bodyKind == "binary" {
		data, path, cleanup, err := a.readAPIBody(options.bodyValue, options.bodyKind)
		if err != nil {
			return err
		}
		if options.bodyKind == "json" {
			if err := validateJSONBody(data, path); err != nil {
				if cleanup != nil {
					cleanup()
				}
				return failf("--data must contain valid JSON.")
			}
		}
		options.body = data
		options.bodyPath = path
		options.bodyCleanup = cleanup
	}
	if options.bodyKind == "json" && !options.hasContentType {
		options.headers = append(options.headers, header{Name: "Content-Type", Value: "application/json"})
	}
	if options.bodyKind == "binary" && !options.hasContentType {
		options.headers = append(options.headers, header{Name: "Content-Type", Value: "application/octet-stream"})
	}
	return nil
}

func (a *App) readAPIBody(value, kind string) ([]byte, string, func(), error) {
	if value == "-" || value == "@-" {
		file, err := os.CreateTemp("", "cf-request-*")
		if err != nil {
			return nil, "", nil, err
		}
		path := file.Name()
		cleanup := func() { _ = os.Remove(path) }
		_, copyErr := io.Copy(file, a.in)
		closeErr := file.Close()
		if copyErr != nil {
			cleanup()
			return nil, "", nil, copyErr
		}
		if closeErr != nil {
			cleanup()
			return nil, "", nil, closeErr
		}
		return nil, path, cleanup, nil
	}
	if strings.HasPrefix(value, "@") {
		path := strings.TrimPrefix(value, "@")
		file, err := os.Open(path)
		if err != nil {
			label := "JSON"
			if kind == "binary" {
				label = "Binary"
			}
			return nil, "", nil, failf("%s request file not found: %s", label, path)
		}
		info, statErr := file.Stat()
		closeErr := file.Close()
		if statErr != nil || !info.Mode().IsRegular() || closeErr != nil {
			label := "JSON"
			if kind == "binary" {
				label = "Binary"
			}
			return nil, "", nil, failf("%s request file not found: %s", label, path)
		}
		return nil, path, nil, nil
	}
	return []byte(value), "", nil, nil
}

func validateJSONBody(data []byte, path string) error {
	if path == "" {
		var value any
		return decodeJSON(data, &value)
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

func (a *App) resolveAPIEndpoint(options *apiOptions) (string, error) {
	endpoint := options.endpoint
	if strings.ContainsAny(endpoint, "\r\n") {
		return "", failf("API endpoint must not contain newlines.")
	}
	if strings.Contains(endpoint, "#") {
		return "", failf("API endpoint fragments are not supported.")
	}
	hasAccount := strings.Contains(endpoint, "{account_id}")
	hasZone := strings.Contains(endpoint, "{zone_id}")
	if options.account != "" && !hasAccount && !hasZone {
		return "", failf("--account requires an endpoint containing {account_id} or {zone_id}.")
	}
	if options.zone != "" && !hasZone {
		return "", failf("--zone requires an endpoint containing {zone_id}.")
	}
	zoneHint := options.zone
	if zoneHint == "" {
		zoneHint = a.env.Get("CF_ZONE_ID")
	}
	if hasZone && strings.TrimSpace(zoneHint) == "" {
		return "", failf("The endpoint contains {zone_id}; pass --zone <zone-id|zone-name> or set CF_ZONE_ID.")
	}
	var accountID string
	if hasAccount || options.account != "" {
		account, err := a.resolveAccount(a.ctx, options.account)
		if err != nil {
			return "", err
		}
		if !isHexID(account.ID) {
			return "", failf("Cloudflare returned an invalid account ID.")
		}
		accountID = strings.ToLower(account.ID)
		endpoint = strings.ReplaceAll(endpoint, "{account_id}", accountID)
	}
	if hasZone {
		// Keep previews with two explicit IDs offline. Requests that actually
		// use an account and a zone ID must verify ownership first.
		previewIDs := options.dryRun && isHexID(options.zone) && isHexID(options.account)
		zone, err := a.resolveAPIZone(zoneHint, accountID, previewIDs)
		if err != nil {
			return "", err
		}
		endpoint = strings.ReplaceAll(endpoint, "{zone_id}", zone.ID)
	}
	if endpoint == cloudflareAPIBase || strings.HasPrefix(endpoint, cloudflareAPIBase+"/") || strings.HasPrefix(endpoint, cloudflareAPIBase+"?") {
		return endpoint, nil
	}
	if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
		return "", failf("Refusing to send Cloudflare credentials to a non-Cloudflare URL. Pass a path below /client/v4.")
	}
	trimmed := endpoint
	if trimmed == "/client/v4" || trimmed == "client/v4" {
		return cloudflareAPIBase, nil
	}
	for _, prefix := range []string{"/client/v4/", "client/v4/"} {
		if strings.HasPrefix(trimmed, prefix) {
			return cloudflareAPIBase + "/" + strings.TrimPrefix(trimmed, prefix), nil
		}
	}
	for _, prefix := range []string{"/client/v4?", "client/v4?"} {
		if strings.HasPrefix(trimmed, prefix) {
			return cloudflareAPIBase + "?" + strings.TrimPrefix(trimmed, prefix), nil
		}
	}
	if strings.HasPrefix(trimmed, "/") {
		return cloudflareAPIBase + trimmed, nil
	}
	return cloudflareAPIBase + "/" + trimmed, nil
}

func (a *App) resolveAPIZone(hint, accountID string, previewIDs bool) (zoneRef, error) {
	if accountID == "" {
		return a.resolveZone(a.ctx, hint, hint)
	}
	if !isHexID(hint) {
		name := normalizeDNSName(hint)
		if name == "" {
			return zoneRef{}, failf("Specify a zone name or ID.")
		}
		return a.resolveNamedZone(name, accountID)
	}
	id := strings.ToLower(hint)
	zone := zoneRef{ID: id, Name: id}
	if previewIDs {
		return zone, nil
	}
	zone, err := a.hydrateZoneRef(a.ctx, zone)
	if err != nil {
		return zoneRef{}, err
	}
	if !strings.EqualFold(zone.AccountID, accountID) {
		return zoneRef{}, failf("The zone ID does not match the selected account. Check --account and --zone.")
	}
	return zone, nil
}

func encodeQueryComponent(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

func appendQuery(endpoint, name, value string) string {
	separator := "?"
	if strings.Contains(endpoint, "?") {
		separator = "&"
	}
	if strings.HasSuffix(endpoint, "?") || strings.HasSuffix(endpoint, "&") {
		separator = ""
	}
	return endpoint + separator + encodeQueryComponent(name) + "=" + encodeQueryComponent(value)
}

func hasPageOrCursor(endpoint string) bool {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return false
	}
	query := parsed.Query()
	return query.Has("page") || query.Has("cursor")
}

func (a *App) runAPISingle(options apiOptions) error {
	input := request{
		Method:   options.method,
		URL:      options.endpoint,
		Headers:  options.headers,
		Body:     options.body,
		BodyPath: options.bodyPath,
		Forms:    options.forms,
	}
	var output *atomicOutput
	if options.output != "" {
		var err error
		output, err = newAtomicOutput(options.output)
		if err != nil {
			return err
		}
		defer output.discard()
		input.ResponseSink = output.sink
	}

	result, err := a.client.requestInput(a.ctx, input, options.retries)
	if err != nil {
		return err
	}
	if result.Status < 200 || result.Status >= 300 {
		body, err := responseBody(result, output)
		if err != nil {
			return err
		}
		return cloudflareResponseError(result.Status, options.method, options.endpoint, body, false, options.headers, a.auth.headers)
	}
	if output == nil {
		if value, decodeErr := decodeAny(result.Body); decodeErr == nil {
			if object, ok := value.(map[string]any); ok {
				if success, exists := object["success"].(bool); exists && !success {
					return cloudflareResponseError(result.Status, options.method, options.endpoint, result.Body, true, options.headers, a.auth.headers)
				}
			}
		}
	} else {
		logicalFailure, err := output.hasFalseSuccess()
		if err != nil {
			return err
		}
		if logicalFailure {
			body, err := responseBody(result, output)
			if err != nil {
				return err
			}
			return cloudflareResponseError(result.Status, options.method, options.endpoint, body, true, options.headers, a.auth.headers)
		}
	}
	if options.includeHeaders {
		if _, err := a.out.Write(result.RawHeaders); err != nil {
			return err
		}
	}
	if output != nil {
		return output.commit()
	}
	if options.jqFilter != "" {
		return a.runJQ(options.jqFilter, result.Body)
	}
	if options.resultOnly {
		value, err := decodeAny(result.Body)
		if err != nil {
			return failf("--result requires a standard JSON response containing a result field.")
		}
		object, ok := value.(map[string]any)
		if !ok {
			return failf("--result requires a standard JSON response containing a result field.")
		}
		resultValue, ok := object["result"]
		if !ok {
			return failf("--result requires a standard JSON response containing a result field.")
		}
		return writeJSON(a.out, resultValue, true)
	}
	return a.writeDefaultBody(result.Body)
}

func (a *App) writeDefaultBody(body []byte) error {
	if a.terminal {
		if value, err := decodeAny(body); err == nil {
			return writeJSON(a.out, value, true)
		}
	}
	_, err := a.out.Write(body)
	return err
}

func (a *App) runJQ(filter string, data []byte) error {
	command := sanitizedCommand("jq", filter)
	command.Stdin = bytes.NewReader(data)
	command.Stdout = a.out
	command.Stderr = a.err
	if err := command.Run(); err != nil {
		return silentExit(1)
	}
	return nil
}

type atomicOutput struct {
	path          string
	temporaryPath string
	committed     bool
}

func newAtomicOutput(path string) (*atomicOutput, error) {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".cf-output-*")
	if err != nil {
		return nil, err
	}
	temporaryPath := temporary.Name()
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryPath)
		return nil, err
	}
	return &atomicOutput{path: path, temporaryPath: temporaryPath}, nil
}

func (o *atomicOutput) sink() (io.WriteCloser, error) {
	file, err := os.OpenFile(o.temporaryPath, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	return &syncWriteCloser{File: file}, nil
}

func (o *atomicOutput) commit() error {
	if err := os.Rename(o.temporaryPath, o.path); err != nil {
		return err
	}
	o.committed = true
	return nil
}

func (o *atomicOutput) discard() {
	if !o.committed {
		_ = os.Remove(o.temporaryPath)
	}
}

func (o *atomicOutput) hasFalseSuccess() (bool, error) {
	file, err := os.Open(o.temporaryPath)
	if err != nil {
		return false, err
	}
	defer file.Close()
	return jsonObjectHasFalseSuccess(file), nil
}

type syncWriteCloser struct{ *os.File }

func (w *syncWriteCloser) Close() error {
	syncErr := w.Sync()
	closeErr := w.File.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func responseBody(result response, output *atomicOutput) ([]byte, error) {
	if output == nil {
		return result.Body, nil
	}
	return os.ReadFile(output.temporaryPath)
}

func jsonObjectHasFalseSuccess(reader io.Reader) bool {
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	first, err := decoder.Token()
	if err != nil {
		return false
	}
	delimiter, ok := first.(json.Delim)
	if !ok || delimiter != '{' {
		return false
	}
	falseSuccess := false
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return false
		}
		value, err := decoder.Token()
		if err != nil {
			return false
		}
		if key == "success" {
			if success, ok := value.(bool); ok && !success {
				falseSuccess = true
			}
		}
		if err := skipJSONToken(decoder, value); err != nil {
			return false
		}
	}
	if _, err := decoder.Token(); err != nil {
		return false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return false
	}
	return falseSuccess
}

func skipJSONToken(decoder *json.Decoder, token any) error {
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		for decoder.More() {
			if _, err := decoder.Token(); err != nil {
				return err
			}
			value, err := decoder.Token()
			if err != nil {
				return err
			}
			if err := skipJSONToken(decoder, value); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	case '[':
		for decoder.More() {
			value, err := decoder.Token()
			if err != nil {
				return err
			}
			if err := skipJSONToken(decoder, value); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delimiter)
	}
}

func atomicWriteOutput(path string, data []byte) error {
	output, err := newAtomicOutput(path)
	if err != nil {
		return err
	}
	defer output.discard()
	writer, err := output.sink()
	if err != nil {
		return err
	}
	if _, err := writer.Write(data); err != nil {
		writer.Close()
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return output.commit()
}

func (a *App) runAPIPagination(options apiOptions) error {
	baseURL := options.endpoint
	requestURL := baseURL
	previousCursor := ""
	currentPage := 1
	var combined []any
	for requests := 1; ; requests++ {
		result, err := a.client.request(a.ctx, options.method, requestURL, nil, options.headers, nil, options.retries)
		if err != nil {
			return err
		}
		if result.Status < 200 || result.Status >= 300 {
			return cloudflareResponseError(result.Status, options.method, requestURL, result.Body, false, options.headers, a.auth.headers)
		}
		value, err := decodeAny(result.Body)
		if err != nil {
			return failf("--paginate requires a standard JSON response whose result is an array.")
		}
		object, ok := value.(map[string]any)
		if !ok {
			return failf("--paginate requires a standard JSON response whose result is an array.")
		}
		if success, exists := object["success"].(bool); exists && !success {
			return cloudflareResponseError(result.Status, options.method, requestURL, result.Body, true, options.headers, a.auth.headers)
		}
		items, ok := object["result"].([]any)
		if !ok {
			return failf("--paginate requires a standard JSON response whose result is an array.")
		}
		combined = append(combined, items...)
		cursor, totalPages := paginationInfo(object)
		hasNext := false
		if cursor != "" && cursor != previousCursor {
			previousCursor = cursor
			requestURL = appendQuery(baseURL, "cursor", cursor)
			hasNext = true
		} else if totalPages > currentPage {
			currentPage++
			requestURL = appendQuery(baseURL, "page", strconv.Itoa(currentPage))
			hasNext = true
		}
		if !hasNext {
			break
		}
		if requests >= options.maxPages {
			return failf("Pagination exceeded --max-pages %d before reaching the final page.", options.maxPages)
		}
	}
	data := compactJSON(combined)
	if options.jqFilter != "" {
		return a.runJQ(options.jqFilter, data)
	}
	return writeJSON(a.out, combined, true)
}

func paginationInfo(object map[string]any) (string, int) {
	cursor := stringValue(object["cursor"])
	totalPages := 0
	if info, ok := object["result_info"].(map[string]any); ok {
		if value := stringValue(info["cursor"]); value != "" {
			cursor = value
		} else if cursors, ok := info["cursors"].(map[string]any); ok {
			if value := stringValue(cursors["after"]); value != "" {
				cursor = value
			}
		}
		if number, ok := parseJSONNumber(info["total_pages"]); ok {
			totalPages = int(number)
		}
	}
	return cursor, totalPages
}

func contextOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}
