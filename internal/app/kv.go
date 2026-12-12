package app

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
)

const kvBulkChunkSize = 10000
const defaultKVRetryCount = 5
const maxKVValueBytes int64 = 25 * 1024 * 1024

type kvOptions struct {
	account    string
	yes        bool
	dryRun     bool
	ttl        string
	expiration string
	metadata   string
	file       string
	stdin      bool
	retries    int
	rest       []string
}

type kvValueSnapshot struct {
	path string
}

type kvValueInput struct {
	body     []byte
	filePath string
	reader   io.Reader
}

func (a *App) runKV(args []string) error {
	if len(args) == 0 {
		io.WriteString(a.out, helpText(a.out, "kv"))
		return silentExit(1)
	}
	action := args[0]
	rest := args[1:]
	switch action {
	case "namespaces", "namespace", "ns":
		if len(rest) > 0 && (rest[0] == "list" || rest[0] == "ls") {
			rest = rest[1:]
		}
		return a.runKVNamespaces(rest)
	case "list", "ls":
		return a.runKVList(rest)
	case "get":
		return a.runKVGet(rest)
	case "set":
		return a.runKVSet(rest)
	case "delete", "del", "rm":
		return a.runKVDelete(rest)
	case "truc":
		return failf("Unknown kv subcommand 'truc' (did you mean 'trunc'?)")
	case "trunc", "truncate":
		return a.runKVTruncate(rest)
	default:
		io.WriteString(a.out, helpText(a.out, "kv"))
		return silentExit(1)
	}
}

func (a *App) parseKVOptions(args []string) (kvOptions, error) {
	retries, err := configuredKVRetryCount(a.env)
	options := kvOptions{account: a.env.Get("CF_ACCOUNT_ID"), retries: retries}
	if err != nil {
		return options, err
	}
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		readValue := func() (string, error) {
			if len(args) == 0 || isDryRunFlag(args[0]) {
				return "", failf("%s requires a value.", arg)
			}
			value := args[0]
			args = args[1:]
			return value, nil
		}
		switch {
		case arg == "--account" || arg == "--account-id":
			value, err := readValue()
			if err != nil {
				return options, err
			}
			options.account = value
		case strings.HasPrefix(arg, "--account=") || strings.HasPrefix(arg, "--account-id="):
			options.account = strings.SplitN(arg, "=", 2)[1]
		case arg == "--yes" || arg == "-y":
			options.yes = true
		case isDryRunFlag(arg):
			options.dryRun = true
		case arg == "--ttl":
			value, err := readValue()
			if err != nil {
				return options, err
			}
			options.ttl = value
		case arg == "--expiration":
			value, err := readValue()
			if err != nil {
				return options, err
			}
			options.expiration = value
		case arg == "--metadata":
			value, err := readValue()
			if err != nil {
				return options, err
			}
			options.metadata = value
		case arg == "--file" || arg == "--path":
			value, err := readValue()
			if err != nil {
				return options, err
			}
			options.file = value
		case arg == "--stdin":
			options.stdin = true
		case arg == "--":
			options.rest = append(options.rest, args...)
			args = nil
		case strings.HasPrefix(arg, "--"):
			return options, failf("Unknown argument: %s", arg)
		default:
			options.rest = append(options.rest, arg)
		}
	}
	return options, nil
}

func configuredKVRetryCount(env *Environment) (int, error) {
	configured := env.Get("CF_KV_BULK_RETRIES")
	if configured == "" {
		return defaultKVRetryCount, nil
	}
	value, err := strconv.Atoi(configured)
	if err != nil || value < 0 {
		return 0, failf("CF_KV_BULK_RETRIES must be a non-negative integer (got: %s)", configured)
	}
	if value > maxAPIRetries {
		return 0, failf("CF_KV_BULK_RETRIES cannot exceed %d.", maxAPIRetries)
	}
	return value, nil
}

func kvHasValueFlags(options kvOptions) bool {
	return options.ttl != "" || options.expiration != "" || options.metadata != "" || options.file != "" || options.stdin
}

func (a *App) kvUsageError() error {
	io.WriteString(a.out, helpText(a.out, "kv"))
	return silentExit(1)
}

func (a *App) runKVNamespaces(args []string) error {
	options, err := a.parseKVOptions(args)
	if err != nil {
		return err
	}
	if options.yes || options.dryRun || kvHasValueFlags(options) {
		return failf("Unsupported flag(s) for kv namespaces list.")
	}
	if len(options.rest) > 1 {
		return a.kvUsageError()
	}
	pattern := ""
	if len(options.rest) == 1 {
		pattern = options.rest[0]
	}
	account, err := a.resolveAccount(a.ctx, options.account)
	if err != nil {
		return err
	}
	namespaces, err := a.fetchKVNamespaces(a.ctx, account.ID)
	if err != nil {
		return err
	}
	for _, namespace := range namespaces {
		if namespace.ID == "" {
			continue
		}
		title := namespace.Title
		if title == "" {
			title = namespace.ID
		}
		if pattern == "" || shellGlobMatch(pattern, title) || shellGlobMatch(pattern, namespace.ID) {
			fmt.Fprintf(a.out, "%s\t%s\n", title, namespace.ID)
		}
	}
	return nil
}

func kvGlobPrefix(pattern string) string {
	var prefix strings.Builder
	escaped := false
	for _, char := range pattern {
		if escaped {
			prefix.WriteRune(char)
			escaped = false
			continue
		}
		if char == '\\' {
			escaped = true
			continue
		}
		if char == '*' || char == '?' || char == '[' {
			return prefix.String()
		}
		prefix.WriteRune(char)
	}
	if escaped {
		prefix.WriteRune('\\')
	}
	return prefix.String()
}

func kvIsGlob(value string) bool {
	return strings.ContainsAny(value, "*?[")
}

func (a *App) walkKVKeys(accountID, namespaceID, prefix string, retries int, visit func(string) error) (int, error) {
	cursor := ""
	seenCursor := make(map[string]bool)
	total := 0
	for {
		endpoint := fmt.Sprintf("%s/accounts/%s/storage/kv/namespaces/%s/keys?limit=1000", a.client.base, accountID, namespaceID)
		if prefix != "" {
			endpoint += "&prefix=" + encodeQueryComponent(prefix)
		}
		if cursor != "" {
			endpoint += "&cursor=" + encodeQueryComponent(cursor)
		}
		envelope, err := a.client.requestJSONRetries(a.ctx, http.MethodGet, endpoint, nil, retries)
		if err != nil {
			return total, kvAddHint(err, "Listing keys requires Workers KV read access on the account.")
		}
		items, err := envelopeResultArray(envelope)
		if err != nil {
			return total, err
		}
		for _, raw := range items {
			if item, ok := raw.(map[string]any); ok {
				if name := stringValue(item["name"]); name != "" {
					if err := visit(name); err != nil {
						return total, err
					}
					total++
				}
			}
		}
		next := ""
		if info, ok := envelope["result_info"].(map[string]any); ok {
			next = stringValue(info["cursor"])
		}
		if next == "" {
			next = stringValue(envelope["cursor"])
		}
		if next == "" {
			return total, nil
		}
		if next == cursor || seenCursor[next] {
			return total, failf("Cloudflare returned a repeated Workers KV pagination cursor; refusing a partial key listing.")
		}
		seenCursor[next] = true
		cursor = next
	}
}

func (a *App) listKVKeys(accountID, namespaceID, prefix string, retries int) ([]string, error) {
	var keys []string
	_, err := a.walkKVKeys(accountID, namespaceID, prefix, retries, func(key string) error {
		keys = append(keys, key)
		return nil
	})
	return keys, err
}

type kvKeySpool struct {
	file    *os.File
	encoder *json.Encoder
	count   int
}

func newKVKeySpool() (*kvKeySpool, error) {
	file, err := os.CreateTemp("", "cf-kv-keys-*")
	if err != nil {
		return nil, err
	}
	return &kvKeySpool{file: file, encoder: json.NewEncoder(file)}, nil
}

func (spool *kvKeySpool) add(key string) error {
	if err := spool.encoder.Encode(key); err != nil {
		return err
	}
	spool.count++
	return nil
}

func (spool *kvKeySpool) visit(limit int, callback func(string) error) error {
	if _, err := spool.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	decoder := json.NewDecoder(bufio.NewReader(spool.file))
	visited := 0
	for limit <= 0 || visited < limit {
		var key string
		if err := decoder.Decode(&key); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if err := callback(key); err != nil {
			return err
		}
		visited++
	}
	return nil
}

func (spool *kvKeySpool) print(writer io.Writer, limit int) error {
	return spool.visit(limit, func(key string) error {
		_, err := fmt.Fprintln(writer, key)
		return err
	})
}

func (spool *kvKeySpool) close() {
	name := spool.file.Name()
	_ = spool.file.Close()
	_ = os.Remove(name)
}

func (a *App) runKVList(args []string) error {
	options, err := a.parseKVOptions(args)
	if err != nil {
		return err
	}
	if options.yes || options.dryRun || kvHasValueFlags(options) {
		return failf("Unsupported flag(s) for kv list.")
	}
	if len(options.rest) < 1 || len(options.rest) > 2 {
		return a.kvUsageError()
	}
	namespaceReference := options.rest[0]
	pattern := ""
	if len(options.rest) == 2 {
		pattern = options.rest[1]
	}
	account, namespace, err := a.resolveKVContext(options.account, namespaceReference)
	if err != nil {
		return err
	}
	_ = account
	spool, err := newKVKeySpool()
	if err != nil {
		return err
	}
	defer spool.close()
	_, err = a.walkKVKeys(account.ID, namespace.ID, kvGlobPrefix(pattern), options.retries, func(key string) error {
		if pattern == "" || shellGlobMatch(pattern, key) {
			return spool.add(key)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return spool.print(a.out, 0)
}

func (a *App) resolveKVContext(accountHint, namespaceReference string) (accountRef, namespaceRef, error) {
	account, err := a.resolveAccount(a.ctx, accountHint)
	if err != nil {
		return accountRef{}, namespaceRef{}, err
	}
	namespace, err := a.resolveKVNamespace(a.ctx, account.ID, namespaceReference)
	if err != nil {
		return accountRef{}, namespaceRef{}, err
	}
	if account.Name == "" {
		account.Name = account.ID
	}
	if namespace.Title == "" {
		namespace.Title = namespace.ID
	}
	return account, namespace, nil
}

func (a *App) runKVGet(args []string) error {
	options, err := a.parseKVOptions(args)
	if err != nil {
		return err
	}
	if options.yes || options.dryRun || kvHasValueFlags(options) {
		return failf("Unsupported flag(s) for kv get.")
	}
	if len(options.rest) != 2 {
		return a.kvUsageError()
	}
	account, namespace, err := a.resolveKVContext(options.account, options.rest[0])
	if err != nil {
		return err
	}
	return a.getKVValue(account.ID, namespace.ID, options.rest[1])
}

func (a *App) getKVValue(accountID, namespaceID, key string) error {
	endpoint := fmt.Sprintf("%s/accounts/%s/storage/kv/namespaces/%s/values/%s", a.client.base, accountID, namespaceID, encodeQueryComponent(key))
	result, err := a.client.request(a.ctx, http.MethodGet, endpoint, nil, nil, nil, 0)
	if err != nil {
		return err
	}
	a.debugf("kv get key status: %d", result.Status)
	if result.Status >= 200 && result.Status < 300 {
		_, err = a.out.Write(result.Body)
		return err
	}
	if _, decodeErr := decodeAny(result.Body); decodeErr == nil {
		details := diagnosticSensitiveText(kvErrorMessages(result.Body), endpoint, a.client.auth.headers)
		return plainExitf(3, "%s%sHint: Reading a key requires Workers KV read access on the account.", details, newlineIf(details))
	}
	return plainExitf(3, "HTTP %d\n%s", result.Status, diagnosticSensitiveText(string(result.Body), endpoint, a.client.auth.headers))
}

func kvErrorMessages(data []byte) string {
	root, err := decodeAny(data)
	if err != nil {
		return ""
	}
	object, ok := root.(map[string]any)
	if !ok {
		return ""
	}
	items, _ := object["errors"].([]any)
	lines := make([]string, 0, len(items))
	for _, raw := range items {
		if item, ok := raw.(map[string]any); ok {
			if message := stringValue(item["message"]); message != "" {
				lines = append(lines, "- "+message)
			}
		}
	}
	return strings.Join(lines, "\n")
}

func newlineIf(value string) string {
	if value == "" {
		return ""
	}
	return "\n"
}

func (a *App) runKVSet(args []string) error {
	options, err := a.parseKVOptions(args)
	if err != nil {
		return err
	}
	if options.yes {
		return failf("--yes is not supported for kv set.")
	}
	if options.file != "" && options.stdin {
		return failf("Use either --file/--path or --stdin, not both.")
	}

	ttl, expiration, metadata, err := a.validateKVSetOptions(options)
	if err != nil {
		return err
	}
	if options.file != "" || options.stdin {
		if len(options.rest) != 2 {
			return a.kvUsageError()
		}
	} else if len(options.rest) != 3 {
		return a.kvUsageError()
	}
	namespaceReference, key := options.rest[0], options.rest[1]
	inlineValue := ""
	if len(options.rest) == 3 {
		inlineValue = options.rest[2]
	}
	if options.dryRun {
		account, namespace, err := a.resolveKVContext(options.account, namespaceReference)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.err, "would set key '%s' in namespace '%s' (%s) in account '%s' (%s)\n", key, namespace.Title, namespace.ID, account.Name, account.ID)
		if ttl != 0 {
			fmt.Fprintf(a.err, "  ttl: %d\n", ttl)
		}
		if expiration != 0 {
			fmt.Fprintf(a.err, "  expiration: %d\n", expiration)
		}
		if metadata != nil {
			fmt.Fprintf(a.err, "  metadata: %s\n", string(compactJSON(metadata)))
		}
		switch {
		case options.file != "":
			fmt.Fprintf(a.err, "  value: from file %s\n", options.file)
		case options.stdin:
			fmt.Fprintln(a.err, "  value: from stdin")
		default:
			fmt.Fprintln(a.err, "  value: (inline)")
		}
		return nil
	}

	input := kvValueInput{}
	switch {
	case options.file != "":
		if err := validateRegularFile(options.file); err != nil {
			return err
		}
		input.filePath = options.file
	case options.stdin:
		input.reader = a.in
	default:
		if err := validateKVValueSize(int64(len(inlineValue))); err != nil {
			return err
		}
		input.body = []byte(inlineValue)
	}

	account, namespace, err := a.resolveKVContext(options.account, namespaceReference)
	if err != nil {
		return err
	}
	retries := 0
	withOptions := ttl != 0 || expiration != 0 || metadata != nil
	if withOptions {
		retries = options.retries
	}
	if err := a.putKVValueInputWithOptions(account.ID, namespace.ID, key, input, ttl, expiration, metadata, retries); err != nil {
		return err
	}
	if withOptions {
		a.println("set '%s'", key)
		return nil
	}
	switch {
	case options.file != "":
		a.println("set '%s' (from file)", key)
	case options.stdin:
		a.println("set '%s' (from stdin)", key)
	default:
		a.println("set '%s'", key)
	}
	return nil
}

func (a *App) validateKVSetOptions(options kvOptions) (int64, int64, map[string]any, error) {
	var ttl, expiration int64
	if options.ttl != "" {
		value, err := strconv.ParseInt(options.ttl, 10, 64)
		if err != nil || value < 0 {
			return 0, 0, nil, failf("--ttl must be an integer number of seconds.")
		}
		if value < 60 {
			return 0, 0, nil, failf("--ttl must be at least 60 seconds.")
		}
		ttl = value
	}
	if options.expiration != "" {
		value, err := strconv.ParseInt(options.expiration, 10, 64)
		if err != nil || value < 0 {
			return 0, 0, nil, failf("--expiration must be an integer UNIX timestamp (seconds).")
		}
		if value < a.now().Unix()+60 {
			return 0, 0, nil, failf("--expiration must be at least 60 seconds in the future.")
		}
		expiration = value
	}
	if ttl != 0 {
		expiration = 0
	}
	var metadata map[string]any
	if options.metadata != "" {
		var decoded any
		if err := decodeJSON([]byte(options.metadata), &decoded); err != nil {
			return 0, 0, nil, failf("--metadata must be a JSON object (example: '{\"env\":\"dev\"}').")
		}
		var ok bool
		metadata, ok = decoded.(map[string]any)
		if !ok {
			return 0, 0, nil, failf("--metadata must be a JSON object (example: '{\"env\":\"dev\"}').")
		}
		if len(compactJSON(metadata)) > 1024 {
			return 0, 0, nil, failf("--metadata exceeds 1024 bytes (Workers KV metadata limit).")
		}
	}
	return ttl, expiration, metadata, nil
}

func validateRegularFile(path string) error {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return failf("File not found: %s", path)
	}
	return validateKVValueSize(info.Size())
}

func validateKVValueSize(size int64) error {
	if size > maxKVValueBytes {
		return failf("Workers KV value exceeds Cloudflare's 25 MiB limit.")
	}
	return nil
}

func spoolKVInput(reader io.Reader) (*kvValueSnapshot, func(), error) {
	file, err := os.CreateTemp("", "cf-kv-value-*")
	if err != nil {
		return nil, nil, err
	}
	path := file.Name()
	cleanup := func() { _ = os.Remove(path) }
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		cleanup()
		return nil, nil, err
	}
	written, err := io.Copy(file, io.LimitReader(reader, maxKVValueBytes+1))
	if err != nil {
		_ = file.Close()
		cleanup()
		return nil, nil, err
	}
	if err := validateKVValueSize(written); err != nil {
		_ = file.Close()
		cleanup()
		return nil, nil, err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		cleanup()
		return nil, nil, err
	}
	if err := file.Close(); err != nil {
		cleanup()
		return nil, nil, err
	}
	return &kvValueSnapshot{path: path}, cleanup, nil
}

func spoolKVFile(path string) (*kvValueSnapshot, func(), error) {
	// Preserve the existing immediate rejection for directories, FIFOs, devices,
	// and known-oversize files before opening the source. The descriptor is
	// checked again after open so a replacement cannot bypass the boundary.
	if err := validateRegularFile(path); err != nil {
		return nil, nil, err
	}
	source, err := os.Open(path)
	if err != nil {
		return nil, nil, failf("File not found: %s", path)
	}
	info, statErr := source.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		_ = source.Close()
		return nil, nil, failf("File not found: %s", path)
	}
	if err := validateKVValueSize(info.Size()); err != nil {
		_ = source.Close()
		return nil, nil, err
	}

	snapshot, cleanup, copyErr := spoolKVInput(source)
	closeErr := source.Close()
	if copyErr != nil {
		return nil, nil, copyErr
	}
	if closeErr != nil {
		cleanup()
		return nil, nil, closeErr
	}
	return snapshot, cleanup, nil
}

func (a *App) putKVValueInputWithOptions(accountID, namespaceID, key string, value kvValueInput, ttl, expiration int64, metadata map[string]any, retries int) error {
	var snapshot *kvValueSnapshot
	var cleanup func()
	var err error
	switch {
	case value.filePath != "":
		snapshot, cleanup, err = spoolKVFile(value.filePath)
	case value.reader != nil:
		snapshot, cleanup, err = spoolKVInput(value.reader)
	default:
		err = validateKVValueSize(int64(len(value.body)))
	}
	if err != nil {
		return err
	}
	if metadata != nil && snapshot == nil {
		snapshot, cleanup, err = spoolKVInput(bytes.NewReader(value.body))
		if err != nil {
			return err
		}
		value.body = nil
	}
	if cleanup != nil {
		defer cleanup()
	}

	input := request{Body: value.body}
	if snapshot != nil {
		if err := validateRegularFile(snapshot.path); err != nil {
			return err
		}
		input.BodyPath = snapshot.path
	}
	endpoint := fmt.Sprintf("%s/accounts/%s/storage/kv/namespaces/%s/values/%s", a.client.base, accountID, namespaceID, encodeQueryComponent(key))
	if ttl != 0 {
		endpoint += "?expiration_ttl=" + strconv.FormatInt(ttl, 10)
	} else if expiration != 0 {
		endpoint += "?expiration=" + strconv.FormatInt(expiration, 10)
	}
	if metadata != nil {
		if input.BodyPath == "" {
			return fmt.Errorf("Workers KV metadata upload requires a file-backed value")
		}
		input.Forms = []string{
			"value=<" + quoteKVFormPath(input.BodyPath),
			"metadata=" + string(compactJSON(metadata)),
		}
		input.Body = nil
		input.BodyPath = ""
	}
	input.Method = http.MethodPut
	input.URL = endpoint
	result, err := a.client.requestInput(a.ctx, input, retries)
	if err != nil {
		return err
	}
	hint := "Writing a key requires Workers KV edit access on the account."
	if result.Status < 200 || result.Status >= 300 {
		return kvAddHint(cloudflareResponseError(result.Status, http.MethodPut, endpoint, result.Body, false, a.client.auth.headers), hint)
	}
	if _, err := decodeEnvelope(result.Body); err != nil {
		return kvAddHint(diagnosticRequestError(err, endpoint, a.client.auth.headers), hint)
	}
	return nil
}

func quoteKVFormPath(path string) string {
	path = strings.ReplaceAll(path, `\`, `\\`)
	path = strings.ReplaceAll(path, `"`, `\"`)
	return `"` + path + `"`
}

func kvAddHint(err error, hint string) error {
	controlled, ok := err.(*exitError)
	if !ok || controlled.code != 3 || hint == "" {
		return err
	}
	message := controlled.message
	if message != "" {
		message += "\n"
	}
	message += "Hint: " + hint
	return &exitError{code: 3, message: message, prefix: false}
}

// Cloudflare can omit either result field. A failed-key list alone identifies
// the complement, but a short count alone cannot identify keys to retry.
func kvBulkDeleteResult(keys []string, result map[string]any) ([]string, int, error) {
	rawCount, hasCount := result["successful_key_count"]
	rawFailed, hasFailed := result["unsuccessful_keys"]
	if !hasCount && !hasFailed {
		return nil, 0, failf("Cloudflare omitted both successful_key_count and unsuccessful_keys.")
	}
	var failed []string
	if hasFailed {
		values, ok := rawFailed.([]any)
		if !ok || len(values) > len(keys) {
			return nil, 0, failf("Cloudflare returned invalid unsuccessful_keys.")
		}
		if len(values) > 0 {
			// Validate against this attempt, so even a later retry cannot
			// replay a key already confirmed deleted by an earlier response.
			pending := make(map[string]bool, len(keys))
			for _, key := range keys {
				pending[key] = true
			}
			for _, value := range values {
				key, ok := value.(string)
				if !ok || !pending[key] {
					return nil, 0, failf("Cloudflare returned a repeated, invalid or unrequested key in unsuccessful_keys.")
				}
				delete(pending, key)
				failed = append(failed, key)
			}
		}
	}
	successful := len(keys) - len(failed)
	if hasCount {
		count, ok := parseJSONNumber(rawCount)
		if !ok || count < 0 || count > float64(len(keys)) || count != float64(int(count)) {
			return nil, 0, failf("Cloudflare returned an invalid successful_key_count.")
		}
		if int(count) != successful {
			err := failf("Cloudflare reported %d successful deletion(s) and listed %d unsuccessful key(s) for a batch of %d.", int(count), len(failed), len(keys))
			if int(count) < successful {
				return nil, int(count), err
			}
			return nil, 0, err
		}
	}
	return failed, successful, nil
}

func (a *App) runKVDelete(args []string) error {
	options, err := a.parseKVOptions(args)
	if err != nil {
		return err
	}
	if kvHasValueFlags(options) {
		return failf("Unsupported flag(s) for kv delete.")
	}
	if len(options.rest) != 2 {
		return a.kvUsageError()
	}
	namespaceReference, keyOrGlob := options.rest[0], options.rest[1]
	account, namespace, err := a.resolveKVContext(options.account, namespaceReference)
	if err != nil {
		return err
	}
	if !kvIsGlob(keyOrGlob) {
		if options.dryRun {
			fmt.Fprintf(a.err, "would delete '%s'\n", keyOrGlob)
			return nil
		}
		if err := a.deleteKVValue(account.ID, namespace.ID, keyOrGlob); err != nil {
			return err
		}
		a.println("deleted '%s'", keyOrGlob)
		return nil
	}
	if options.dryRun && options.yes {
		return failf("Use either --dry-run or --yes, not both.")
	}
	spool, err := newKVKeySpool()
	if err != nil {
		return err
	}
	defer spool.close()
	totalListed, err := a.walkKVKeys(account.ID, namespace.ID, kvGlobPrefix(keyOrGlob), options.retries, func(key string) error {
		if shellGlobMatch(keyOrGlob, key) {
			return spool.add(key)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if totalListed == 0 {
		a.println("no keys found")
		return nil
	}
	if spool.count == 0 {
		a.println("no matching keys")
		return nil
	}
	if options.dryRun {
		fmt.Fprintf(a.err, "would delete %d key(s) matching '%s' from namespace '%s' (%s)\n", spool.count, keyOrGlob, namespace.Title, namespace.ID)
		return spool.print(a.out, 0)
	}
	if !options.yes {
		fmt.Fprintf(a.err, "Refusing to delete %d key(s) matching '%s' without --yes.\n", spool.count, keyOrGlob)
		fmt.Fprintln(a.err, "Run with --dry-run to preview keys, or re-run with --yes to delete.")
		fmt.Fprintln(a.err, "Example key(s):")
		if err := spool.print(a.err, 20); err != nil {
			return err
		}
		return silentExit(2)
	}
	a.println("deleting %d key(s) matching '%s'", spool.count, keyOrGlob)
	deleted, err := a.bulkDeleteKVSpool(account.ID, namespace.ID, spool, options.retries, spool.count, false)
	if err != nil {
		return err
	}
	a.println("deleted %d key(s)", deleted)
	return nil
}

func (a *App) deleteKVValue(accountID, namespaceID, key string) error {
	endpoint := fmt.Sprintf("%s/accounts/%s/storage/kv/namespaces/%s/values/%s", a.client.base, accountID, namespaceID, encodeQueryComponent(key))
	result, err := a.client.request(a.ctx, http.MethodDelete, endpoint, nil, nil, nil, 0)
	if err != nil {
		return err
	}
	if result.Status < 200 || result.Status >= 300 {
		return cloudflareResponseError(result.Status, http.MethodDelete, endpoint, result.Body, false, a.client.auth.headers)
	}
	if _, err := decodeEnvelope(result.Body); err != nil {
		return kvAddHint(diagnosticRequestError(err, endpoint, a.client.auth.headers), "Deleting a key requires Workers KV edit access on the account.")
	}
	return nil
}

func (a *App) bulkDeleteKVKeys(accountID, namespaceID string, keys []string, retries, total int, truncate bool) (int, error) {
	deletedTotal := 0
	for start := 0; start < len(keys); start += kvBulkChunkSize {
		end := start + kvBulkChunkSize
		if end > len(keys) {
			end = len(keys)
		}
		chunk := append([]string(nil), keys[start:end]...)
		var err error
		deletedTotal, err = a.bulkDeleteKVChunk(accountID, namespaceID, chunk, retries, deletedTotal, truncate)
		if err != nil {
			return deletedTotal, err
		}
		a.println("deleted %d / %d", deletedTotal, total)
	}
	return deletedTotal, nil
}

func (a *App) bulkDeleteKVSpool(accountID, namespaceID string, spool *kvKeySpool, retries, total int, truncate bool) (int, error) {
	deletedTotal := 0
	chunk := make([]string, 0, kvBulkChunkSize)
	flush := func() error {
		if len(chunk) == 0 {
			return nil
		}
		var err error
		deletedTotal, err = a.bulkDeleteKVChunk(accountID, namespaceID, chunk, retries, deletedTotal, truncate)
		if err != nil {
			return err
		}
		a.println("deleted %d / %d", deletedTotal, total)
		chunk = chunk[:0]
		return nil
	}
	err := spool.visit(0, func(key string) error {
		chunk = append(chunk, key)
		if len(chunk) == kvBulkChunkSize {
			return flush()
		}
		return nil
	})
	if err != nil {
		return deletedTotal, err
	}
	if err := flush(); err != nil {
		return deletedTotal, err
	}
	return deletedTotal, nil
}

func (a *App) bulkDeleteKVChunk(accountID, namespaceID string, keys []string, retries, deletedTotal int, truncate bool) (int, error) {
	if retries < 0 {
		retries = 0
	} else if retries > maxAPIRetries {
		retries = maxAPIRetries
	}
	operation := "Delete"
	if truncate {
		operation = "Truncate"
	}
	endpoint := fmt.Sprintf("%s/accounts/%s/storage/kv/namespaces/%s/bulk/delete", a.client.base, accountID, namespaceID)
	headers := []header{{Name: "Content-Type", Value: "application/json"}}
	for attempt, delay := 0, initialAPIRetryWait; len(keys) > 0; attempt++ {
		// A lost response or 5xx can follow a committed delete. Replaying the
		// request could remove keys recreated in the meantime. Only retry a
		// rate-limited request or keys explicitly reported as unsuccessful.
		resp, err := a.client.request(a.ctx, http.MethodPost, endpoint, compactJSON(keys), headers, nil, 0)
		if err == nil && resp.Status == http.StatusTooManyRequests && attempt < retries {
			wait := retryAfterWait(resp.Headers.Get("Retry-After"), delay)
			fmt.Fprintf(a.err, "retry %d/%d after HTTP 429 (sleep %s)\n", attempt+1, retries, durationSeconds(wait))
			if err := a.client.waitForRetry(a.ctx, wait); err != nil {
				return deletedTotal, fmt.Errorf("%s incomplete after deleting %d key(s): %w", operation, deletedTotal, err)
			}
			delay = nextAPIRetryWait(delay)
			continue
		}
		var envelope map[string]any
		if err == nil {
			envelope, err = a.client.decodeJSONResponse(resp, http.MethodPost, endpoint)
		}
		if err != nil {
			fmt.Fprintf(a.err, "%s incomplete. Confirmed %d deletion(s). ", operation, deletedTotal)
			if resp.Status < 400 || resp.Status >= 500 {
				fmt.Fprint(a.err, "The remaining outcome is uncertain. ")
			}
			fmt.Fprintln(a.err, "Check the namespace before retrying.")
			return deletedTotal, kvAddHint(err, "Bulk delete requires Workers KV edit access on the account.")
		}
		result, _ := envelope["result"].(map[string]any)
		failed, successful, err := kvBulkDeleteResult(keys, result)
		deletedTotal += successful
		if err != nil {
			return deletedTotal, failf("%v %s incomplete. Confirmed %d deletion(s). The remaining outcome is uncertain. Check the namespace before retrying.", err, operation, deletedTotal)
		}
		if len(failed) == 0 {
			break
		}
		if attempt >= retries {
			suffix := ""
			if attempt > 0 {
				suffix = " even after retries"
			}
			for _, key := range failed {
				fmt.Fprintln(a.err, key)
			}
			return deletedTotal, failf("Bulk delete returned %d unsuccessful key(s)%s. %s incomplete after deleting %d key(s).", len(failed), suffix, operation, deletedTotal)
		}
		fmt.Fprintf(a.err, "retry %d/%d: %d unsuccessful key(s) (sleep %s)\n", attempt+1, retries, len(failed), durationSeconds(delay))
		if err := a.client.waitForRetry(a.ctx, delay); err != nil {
			return deletedTotal, fmt.Errorf("%s incomplete after deleting %d key(s): %w", operation, deletedTotal, err)
		}
		keys = failed
		delay = nextAPIRetryWait(delay)
	}
	return deletedTotal, nil
}

func (a *App) runKVTruncate(args []string) error {
	options, err := a.parseKVOptions(args)
	if err != nil {
		return err
	}
	if kvHasValueFlags(options) {
		return failf("Unsupported flag(s) for kv truncate.")
	}
	if options.dryRun && options.yes {
		return failf("Use either --dry-run or --yes, not both.")
	}
	if len(options.rest) != 1 {
		return a.kvUsageError()
	}
	account, namespace, err := a.resolveKVContext(options.account, options.rest[0])
	if err != nil {
		return err
	}
	spool, err := newKVKeySpool()
	if err != nil {
		return err
	}
	defer spool.close()
	_, err = a.walkKVKeys(account.ID, namespace.ID, "", options.retries, spool.add)
	if err != nil {
		return err
	}
	if spool.count == 0 {
		a.println("namespace '%s' (%s) is already empty in account '%s' (%s)", namespace.Title, namespace.ID, account.Name, account.ID)
		return nil
	}
	if options.dryRun {
		fmt.Fprintf(a.err, "would delete %d key(s) from namespace '%s' (%s) in account '%s' (%s)\n", spool.count, namespace.Title, namespace.ID, account.Name, account.ID)
		return spool.print(a.out, 0)
	}
	if !options.yes {
		fmt.Fprintf(a.err, "Refusing to truncate namespace '%s' (%s) without --yes.\n", namespace.Title, namespace.ID)
		fmt.Fprintln(a.err, "Run with --dry-run to preview keys, or re-run with --yes to delete all keys.")
		fmt.Fprintln(a.err, "Example key(s):")
		if err := spool.print(a.err, 20); err != nil {
			return err
		}
		return silentExit(2)
	}
	a.println("deleting %d key(s) from namespace '%s' (%s) in account '%s' (%s)", spool.count, namespace.Title, namespace.ID, account.Name, account.ID)
	deleted, err := a.bulkDeleteKVSpool(account.ID, namespace.ID, spool, options.retries, spool.count, true)
	if err != nil {
		return err
	}
	a.println("truncated namespace '%s' (%s): deleted %d key(s)", namespace.Title, namespace.ID, deleted)
	return nil
}
