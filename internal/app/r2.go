package app

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	defaultR2Retries       = 2
	maxR2Retries           = 20
	defaultR2PresignExpiry = 3600
	maxR2PresignExpiry     = 7 * 24 * 60 * 60
	// Cloudflare documents the S3 single-request ceiling as 5 MiB less than
	// 5 GiB (4.995 GiB); larger objects require multipart upload.
	maxR2SingleUpload  = 5*1024*1024*1024 - 5*1024*1024
	maxR2MetadataBytes = 8192
	maxR2JSONOutput    = 64 * 1024 * 1024
)

var errR2JSONOutputLimit = errors.New("R2 JSON output limit exceeded")

type r2Options struct {
	account            string
	jurisdiction       string
	retries            int
	jsonOutput         bool
	dryRun             bool
	yes                bool
	output             string
	rangeValue         string
	ifMatch            string
	ifNoneMatch        string
	overwrite          bool
	file               string
	stdin              bool
	prefix             string
	delimiter          string
	startAfter         string
	limit              int
	contentType        string
	cacheControl       string
	contentDisposition string
	contentEncoding    string
	contentLanguage    string
	metadata           map[string]string
	storageClass       string
	expires            int
	rest               []string
	used               map[string]bool
}

func (a *App) runR2(args []string) error {
	if len(args) == 0 {
		io.WriteString(a.out, helpText(a.out, "r2"))
		return silentExit(1)
	}
	action := strings.ToLower(args[0])
	options, err := a.parseR2Options(args[1:])
	if err != nil {
		return err
	}
	switch action {
	case "buckets", "bucket":
		return a.runR2Buckets(options)
	case "list", "ls":
		return a.runR2List(options)
	case "head":
		return a.runR2Head(options)
	case "get":
		return a.runR2Get(options)
	case "put":
		return a.runR2Put(options)
	case "delete", "del", "rm":
		return a.runR2Delete(options)
	case "presign":
		return a.runR2Presign(options)
	default:
		return failf("Unknown r2 command '%s'.", args[0])
	}
}

func (a *App) parseR2Options(args []string) (r2Options, error) {
	options := r2Options{
		account:      firstR2EnvironmentValue(a.env, "CF_R2_ACCOUNT_ID", "R2_ACCOUNT_ID", "CF_ACCOUNT_ID"),
		jurisdiction: firstR2EnvironmentValue(a.env, "CF_R2_JURISDICTION", "R2_JURISDICTION"),
		retries:      defaultR2Retries, expires: defaultR2PresignExpiry,
		metadata: make(map[string]string), used: make(map[string]bool),
	}
	if configured := a.env.Get("CF_R2_RETRIES"); configured != "" {
		value, err := parseNonnegative(configured, "--retry and CF_R2_RETRIES")
		if err != nil {
			return options, err
		}
		options.retries = value
	}
	for len(args) > 0 {
		argument := args[0]
		args = args[1:]
		readValue := func(name string) (string, error) {
			if len(args) == 0 || isDryRunFlag(args[0]) {
				return "", failf("%s requires a value.", name)
			}
			value := args[0]
			args = args[1:]
			if value == "" {
				return "", failf("%s requires a non-empty value.", name)
			}
			return value, nil
		}
		readLongValue := func(name string) (string, bool, error) {
			if argument == name {
				value, err := readValue(name)
				return value, true, err
			}
			if strings.HasPrefix(argument, name+"=") {
				value := strings.TrimPrefix(argument, name+"=")
				if value == "" {
					return "", true, failf("%s requires a non-empty value.", name)
				}
				return value, true, nil
			}
			return "", false, nil
		}
		set := func(name string, target *string, value string) error {
			if options.used[name] {
				return failf("Specify --%s only once.", name)
			}
			options.used[name] = true
			*target = value
			return nil
		}

		switch {
		case argument == "--":
			options.rest = append(options.rest, args...)
			args = nil
		case argument == "--json":
			options.used["json"] = true
			options.jsonOutput = true
		case isDryRunFlag(argument):
			options.used["dry-run"] = true
			options.dryRun = true
		case argument == "--yes" || argument == "-y":
			options.used["yes"] = true
			options.yes = true
		case argument == "--stdin":
			options.used["stdin"] = true
			options.stdin = true
		case argument == "--overwrite":
			options.used["overwrite"] = true
			options.overwrite = true
		case argument == "-o":
			value, err := readValue("-o")
			if err != nil {
				return options, err
			}
			if err := set("output", &options.output, value); err != nil {
				return options, err
			}
		default:
			matched, err := parseR2ValueOption(argument, readLongValue, set, &options)
			if err != nil {
				return options, err
			}
			if matched {
				continue
			}
			if strings.HasPrefix(argument, "-") {
				return options, failf("Unknown r2 argument: %s", argument)
			}
			options.rest = append(options.rest, argument)
		}
	}
	if options.retries > maxR2Retries {
		return options, failf("--retry and CF_R2_RETRIES must not exceed %d.", maxR2Retries)
	}
	return options, nil
}

func firstR2EnvironmentValue(env *Environment, names ...string) string {
	for _, name := range names {
		if value := env.Get(name); value != "" {
			return value
		}
	}
	return ""
}

type r2LongValueReader func(string) (string, bool, error)
type r2OptionSetter func(string, *string, string) error

func parseR2ValueOption(argument string, read r2LongValueReader, set r2OptionSetter, options *r2Options) (bool, error) {
	stringOptions := []struct {
		name   string
		target *string
	}{
		{"account", &options.account}, {"account-id", &options.account},
		{"jurisdiction", &options.jurisdiction}, {"output", &options.output},
		{"range", &options.rangeValue}, {"if-match", &options.ifMatch},
		{"if-none-match", &options.ifNoneMatch}, {"file", &options.file}, {"path", &options.file},
		{"prefix", &options.prefix}, {"delimiter", &options.delimiter}, {"start-after", &options.startAfter},
		{"content-type", &options.contentType}, {"cache-control", &options.cacheControl},
		{"content-disposition", &options.contentDisposition}, {"content-encoding", &options.contentEncoding},
		{"content-language", &options.contentLanguage}, {"storage-class", &options.storageClass},
	}
	for _, candidate := range stringOptions {
		value, matched, err := read("--" + candidate.name)
		if err != nil {
			return true, err
		}
		if !matched {
			continue
		}
		canonical := candidate.name
		if canonical == "account-id" {
			canonical = "account"
		}
		if canonical == "path" {
			canonical = "file"
		}
		if err := set(canonical, candidate.target, value); err != nil {
			return true, err
		}
		return true, nil
	}
	for _, name := range []string{"retry", "limit", "expires"} {
		value, matched, err := read("--" + name)
		if err != nil {
			return true, err
		}
		if !matched {
			continue
		}
		if options.used[name] {
			return true, failf("Specify --%s only once.", name)
		}
		var parsed int
		if name == "retry" {
			parsed, err = parseNonnegative(value, "--retry and CF_R2_RETRIES")
		} else {
			parsed, err = parsePositive(value, "--"+name)
		}
		if err != nil {
			return true, err
		}
		options.used[name] = true
		switch name {
		case "retry":
			options.retries = parsed
		case "limit":
			options.limit = parsed
		case "expires":
			options.expires = parsed
		}
		return true, nil
	}
	value, matched, err := read("--metadata")
	if err != nil {
		return true, err
	}
	if matched {
		key, metadataValue, ok := strings.Cut(value, "=")
		if !ok || key == "" {
			return true, failf("--metadata must use key=value.")
		}
		if strings.ContainsAny(key+metadataValue, "\r\n") {
			return true, failf("R2 metadata must not contain newlines.")
		}
		options.used["metadata"] = true
		options.metadata[key] = metadataValue
		return true, nil
	}
	return false, nil
}

func r2Allowed(options r2Options, allowed ...string) error {
	permitted := make(map[string]bool, len(allowed)+3)
	for _, name := range allowed {
		permitted[name] = true
	}
	var unsupported []string
	for name := range options.used {
		if !permitted[name] {
			unsupported = append(unsupported, "--"+name)
		}
	}
	sort.Strings(unsupported)
	if len(unsupported) > 0 {
		return failf("Unsupported r2 option(s): %s", strings.Join(unsupported, ", "))
	}
	return nil
}

func (a *App) r2Configuration(options r2Options, credentialsRequired bool) (r2ClientConfig, error) {
	accountID := strings.ToLower(strings.TrimSpace(options.account))
	if !isHexID(accountID) {
		return r2ClientConfig{}, failf("R2 S3 requires a 32-character Cloudflare account ID; pass --account <account-id> or set CF_R2_ACCOUNT_ID, R2_ACCOUNT_ID, or CF_ACCOUNT_ID. Account names are not resolved because that would make a separate REST API call.")
	}
	jurisdiction := strings.ToLower(strings.TrimSpace(options.jurisdiction))
	if jurisdiction == "default" {
		jurisdiction = ""
	}
	if jurisdiction != "" && jurisdiction != "eu" && jurisdiction != "fedramp" {
		return r2ClientConfig{}, failf("--jurisdiction must be default, eu, or fedramp.")
	}
	host := accountID + ".r2.cloudflarestorage.com"
	if jurisdiction != "" {
		host = accountID + "." + jurisdiction + ".r2.cloudflarestorage.com"
	}
	config := r2ClientConfig{
		AccountID: accountID, Jurisdiction: jurisdiction,
		Endpoint: "https://" + host, Retries: options.retries,
	}
	if !credentialsRequired {
		return config, nil
	}
	credentials, err := r2CredentialsFromEnvironment(a.env)
	if err != nil {
		return r2ClientConfig{}, err
	}
	config.AccessKeyID = credentials.accessKeyID
	config.SecretAccessKey = credentials.secretAccessKey
	config.SessionToken = credentials.sessionToken
	return config, nil
}

type r2Credentials struct {
	accessKeyID, secretAccessKey, sessionToken string
}

func r2CredentialsFromEnvironment(env *Environment) (r2Credentials, error) {
	families := []struct {
		access, secret, session string
	}{
		{"CF_R2_ACCESS_KEY_ID", "CF_R2_SECRET_ACCESS_KEY", "CF_R2_SESSION_TOKEN"},
		{"R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_SESSION_TOKEN"},
		{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"},
	}
	for _, family := range families {
		credentials := r2Credentials{
			accessKeyID: env.Get(family.access), secretAccessKey: env.Get(family.secret), sessionToken: env.Get(family.session),
		}
		if credentials.accessKeyID == "" && credentials.secretAccessKey == "" && credentials.sessionToken == "" {
			continue
		}
		if credentials.accessKeyID == "" || credentials.secretAccessKey == "" {
			return r2Credentials{}, failf("R2 S3 credentials in the %s/%s family are incomplete; set both values.", family.access, family.secret)
		}
		if strings.ContainsAny(credentials.accessKeyID+credentials.secretAccessKey+credentials.sessionToken, "\r\n") {
			return r2Credentials{}, failf("R2 S3 credentials must not contain newlines.")
		}
		return credentials, nil
	}
	return r2Credentials{}, failf("Set CF_R2_ACCESS_KEY_ID and CF_R2_SECRET_ACCESS_KEY (or R2_*/AWS_* equivalents). CF_API_TOKEN cannot authenticate the R2 S3 API.")
}

func (a *App) newR2Store(config r2ClientConfig) (r2Store, error) {
	if a.verbose != nil {
		client := config.httpClient
		if client == nil {
			client = newR2HTTPClient()
		}
		config.httpClient = verboseR2Client{client, a.verbose}
	}
	factory := a.r2Factory
	if factory == nil {
		factory = newR2SDKStore
	}
	store, err := factory(config)
	if err != nil {
		return nil, failf("Configure R2 S3 client: %v", err)
	}
	return store, nil
}

func (a *App) runR2Buckets(options r2Options) error {
	if err := r2Allowed(options, "account", "jurisdiction", "retry", "json"); err != nil {
		return err
	}
	if len(options.rest) != 0 {
		return failf("r2 buckets does not accept positional arguments.")
	}
	config, err := a.r2Configuration(options, true)
	if err != nil {
		return err
	}
	store, err := a.newR2Store(config)
	if err != nil {
		return err
	}
	if options.jsonOutput {
		return writeR2JSONArray(a.out, func(appendValue func(any) error) error {
			return store.ListBuckets(a.ctx, func(bucket r2BucketInfo) error { return appendValue(bucket) })
		}, "list buckets")
	}
	err = store.ListBuckets(a.ctx, func(bucket r2BucketInfo) error {
		_, writeErr := fmt.Fprintf(a.out, "%s\t%s\n", r2Text(bucket.Name), bucket.CreatedAt)
		return writeErr
	})
	return r2SDKError("list buckets", err)
}

func (a *App) runR2List(options r2Options) error {
	if err := r2Allowed(options, "account", "jurisdiction", "retry", "json", "prefix", "delimiter", "start-after", "limit"); err != nil {
		return err
	}
	if len(options.rest) != 1 {
		return failf("Usage: %s r2 list <bucket> [options]", helpCommandName)
	}
	bucket := options.rest[0]
	if err := validateR2Bucket(bucket); err != nil {
		return err
	}
	config, err := a.r2Configuration(options, true)
	if err != nil {
		return err
	}
	store, err := a.newR2Store(config)
	if err != nil {
		return err
	}
	input := r2ListInput{
		Bucket: bucket, Prefix: options.prefix, Delimiter: options.delimiter,
		StartAfter: options.startAfter, Limit: options.limit,
	}
	if options.jsonOutput {
		return writeR2JSONArray(a.out, func(appendValue func(any) error) error {
			return store.ListObjects(a.ctx, input, func(entry r2ListEntry) error { return appendValue(entry) })
		}, "list objects")
	}
	err = store.ListObjects(a.ctx, input, func(entry r2ListEntry) error {
		if entry.Type == "prefix" {
			_, writeErr := fmt.Fprintf(a.out, "prefix\t%s\n", r2Text(entry.Prefix))
			return writeErr
		}
		_, writeErr := fmt.Fprintf(a.out, "object\t%d\t%s\t%s\t%s\t%s\n",
			entry.Size, entry.LastModified, r2Text(entry.ETag), entry.StorageClass, r2Text(entry.Key))
		return writeErr
	})
	return r2SDKError("list objects", err)
}

func (a *App) runR2Head(options r2Options) error {
	if err := r2Allowed(options, "account", "jurisdiction", "retry", "json", "if-match", "if-none-match"); err != nil {
		return err
	}
	bucket, key, err := r2BucketAndKey(options.rest, "head")
	if err != nil {
		return err
	}
	if err := validateR2ConditionalHeaders(options); err != nil {
		return err
	}
	config, err := a.r2Configuration(options, true)
	if err != nil {
		return err
	}
	store, err := a.newR2Store(config)
	if err != nil {
		return err
	}
	info, err := store.HeadObject(a.ctx, r2ObjectInput{
		Bucket: bucket, Key: key, IfMatch: options.ifMatch, IfNoneMatch: options.ifNoneMatch,
	})
	if err != nil {
		return r2SDKError("head object", err)
	}
	if options.jsonOutput {
		return writeJSON(a.out, info, a.terminal)
	}
	return writeR2ObjectInfo(a.out, info)
}

func (a *App) runR2Get(options r2Options) error {
	if err := r2Allowed(options, "account", "jurisdiction", "retry", "output", "range", "if-match", "if-none-match"); err != nil {
		return err
	}
	bucket, key, err := r2BucketAndKey(options.rest, "get")
	if err != nil {
		return err
	}
	if err := validateR2ConditionalHeaders(options); err != nil {
		return err
	}
	rangeValue, err := normalizeR2Range(options.rangeValue)
	if err != nil {
		return err
	}
	config, err := a.r2Configuration(options, true)
	if err != nil {
		return err
	}
	store, err := a.newR2Store(config)
	if err != nil {
		return err
	}
	result, err := store.GetObject(a.ctx, r2ObjectInput{
		Bucket: bucket, Key: key, Range: rangeValue, IfMatch: options.ifMatch, IfNoneMatch: options.ifNoneMatch,
	})
	if err != nil {
		return r2SDKError("get object", err)
	}
	if result.Body == nil {
		return failf("R2 returned an empty response body.")
	}
	if options.output == "" || options.output == "-" {
		_, copyErr := io.Copy(a.out, result.Body)
		closeErr := result.Body.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}
	output, err := newAtomicOutput(options.output)
	if err != nil {
		_ = result.Body.Close()
		return err
	}
	defer output.discard()
	sink, err := output.sink()
	if err != nil {
		_ = result.Body.Close()
		return err
	}
	_, copyErr := io.Copy(sink, result.Body)
	sinkErr := sink.Close()
	bodyErr := result.Body.Close()
	if copyErr != nil {
		return copyErr
	}
	if sinkErr != nil {
		return sinkErr
	}
	if bodyErr != nil {
		return bodyErr
	}
	return output.commit()
}

func (a *App) runR2Put(options r2Options) error {
	if err := r2Allowed(options, "account", "jurisdiction", "retry", "json", "dry-run", "file", "stdin", "content-type", "cache-control", "content-disposition", "content-encoding", "content-language", "metadata", "storage-class", "overwrite", "if-match"); err != nil {
		return err
	}
	bucket, key, err := r2BucketAndKey(options.rest, "put")
	if err != nil {
		return err
	}
	if (options.file == "") == !options.stdin {
		return failf("Use exactly one of --file/--path or --stdin for r2 put.")
	}
	if options.overwrite && options.ifMatch != "" {
		return failf("Use either --overwrite or --if-match, not both.")
	}
	if err := validateR2PutHeaders(options); err != nil {
		return err
	}
	storageClass, err := normalizeR2StorageClass(options.storageClass)
	if err != nil {
		return err
	}
	config, err := a.r2Configuration(options, false)
	if err != nil {
		return err
	}
	// Validate credentials and construct the local signer before consuming a
	// potentially large stdin stream. File inputs remain statted first so an
	// oversized or missing file fails without unnecessary client construction.
	var store r2Store
	if !options.dryRun && options.stdin {
		config, err = a.r2Configuration(options, true)
		if err != nil {
			return err
		}
		store, err = a.newR2Store(config)
		if err != nil {
			return err
		}
	}
	path, size, cleanup, err := a.r2PutSource(options)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}
	if size > maxR2SingleUpload {
		return failf("R2 single-part uploads are limited to %d bytes; use an S3 multipart-capable tool for this file.", maxR2SingleUpload)
	}
	ifNoneMatch := "*"
	if options.overwrite || options.ifMatch != "" {
		ifNoneMatch = ""
	}
	input := r2PutInput{
		Bucket: bucket, Key: key, Path: path, Size: size,
		ContentType: options.contentType, CacheControl: options.cacheControl,
		ContentDisposition: options.contentDisposition, ContentEncoding: options.contentEncoding,
		ContentLanguage: options.contentLanguage, Metadata: options.metadata,
		StorageClass: storageClass, IfMatch: options.ifMatch, IfNoneMatch: ifNoneMatch,
	}
	if options.dryRun {
		plan := map[string]any{
			"dry_run": true, "operation": "put", "bucket": bucket, "key": key,
			"endpoint": config.Endpoint,
		}
		if size >= 0 {
			plan["size"] = size
		}
		if options.stdin {
			plan["source"] = "stdin (not read)"
		} else {
			plan["source"] = options.file
		}
		if ifNoneMatch != "" {
			plan["if_none_match"] = ifNoneMatch
		}
		if options.ifMatch != "" {
			plan["if_match"] = options.ifMatch
		}
		if options.jsonOutput {
			return writeJSON(a.out, plan, a.terminal)
		}
		var rendered strings.Builder
		fmt.Fprintf(&rendered, "would PUT %s\n  endpoint: %s\n  source: %s\n", r2URI(bucket, key), config.Endpoint, plan["source"])
		if size >= 0 {
			fmt.Fprintf(&rendered, "  size: %d\n", size)
		}
		if ifNoneMatch != "" {
			fmt.Fprintln(&rendered, "  condition: object must not already exist")
		} else if options.ifMatch != "" {
			fmt.Fprintf(&rendered, "  condition: ETag must match %s\n", r2Text(options.ifMatch))
		} else {
			fmt.Fprintln(&rendered, "  condition: overwrite allowed")
		}
		_, err := io.WriteString(a.out, rendered.String())
		return err
	}
	if store == nil {
		config, err = a.r2Configuration(options, true)
		if err != nil {
			return err
		}
		store, err = a.newR2Store(config)
		if err != nil {
			return err
		}
	}
	result, err := store.PutObject(a.ctx, input)
	if err != nil {
		return r2SDKError("put object", err)
	}
	output := map[string]any{"bucket": bucket, "key": key, "size": size}
	if result.ETag != "" {
		output["etag"] = result.ETag
	}
	if result.VersionID != "" {
		output["version_id"] = result.VersionID
	}
	if options.jsonOutput {
		return writeJSON(a.out, output, a.terminal)
	}
	var rendered strings.Builder
	fmt.Fprintf(&rendered, "uploaded %s  size=%d", r2URI(bucket, key), size)
	if result.ETag != "" {
		fmt.Fprintf(&rendered, "  etag=%s", r2Text(result.ETag))
	}
	fmt.Fprintln(&rendered)
	_, err = io.WriteString(a.out, rendered.String())
	return err
}

func (a *App) runR2Delete(options r2Options) error {
	if err := r2Allowed(options, "account", "jurisdiction", "retry", "json", "dry-run", "yes"); err != nil {
		return err
	}
	bucket, key, err := r2BucketAndKey(options.rest, "delete")
	if err != nil {
		return err
	}
	if options.dryRun && options.yes {
		return failf("Use either --dry-run or --yes, not both.")
	}
	config, err := a.r2Configuration(options, false)
	if err != nil {
		return err
	}
	if options.dryRun {
		if options.jsonOutput {
			return writeJSON(a.out, map[string]any{
				"dry_run": true, "operation": "delete", "bucket": bucket, "key": key, "endpoint": config.Endpoint,
			}, a.terminal)
		}
		_, err := fmt.Fprintf(a.out, "would DELETE %s\n  endpoint: %s\n", r2URI(bucket, key), config.Endpoint)
		return err
	}
	if !options.yes {
		confirmed, err := a.confirmR2(fmt.Sprintf("Permanently delete %s?", r2URI(bucket, key)))
		if err != nil {
			return err
		}
		if !confirmed {
			return silentExit(1)
		}
	}
	config, err = a.r2Configuration(options, true)
	if err != nil {
		return err
	}
	store, err := a.newR2Store(config)
	if err != nil {
		return err
	}
	if err := store.DeleteObject(a.ctx, r2ObjectInput{Bucket: bucket, Key: key}); err != nil {
		return r2SDKError("delete object", err)
	}
	if options.jsonOutput {
		return writeJSON(a.out, map[string]any{"deleted": true, "bucket": bucket, "key": key}, a.terminal)
	}
	_, err = fmt.Fprintf(a.out, "deleted %s\n", r2URI(bucket, key))
	return err
}

func (a *App) runR2Presign(options r2Options) error {
	if err := r2Allowed(options, "account", "jurisdiction", "json", "expires", "content-type", "overwrite", "if-match"); err != nil {
		return err
	}
	if len(options.rest) != 3 {
		return failf("Usage: %s r2 presign <get|put|head|delete> <bucket> <key> [options]", helpCommandName)
	}
	operation := strings.ToLower(options.rest[0])
	if operation != "get" && operation != "put" && operation != "head" && operation != "delete" {
		return failf("r2 presign operation must be get, put, head, or delete.")
	}
	bucket, key, err := r2BucketAndKey(options.rest[1:], "presign")
	if err != nil {
		return err
	}
	if options.expires < 1 || options.expires > maxR2PresignExpiry {
		return failf("--expires must be between 1 and %d seconds.", maxR2PresignExpiry)
	}
	if operation != "put" && (options.contentType != "" || options.overwrite || options.ifMatch != "") {
		return failf("--content-type, --overwrite, and --if-match are only supported by r2 presign put.")
	}
	if options.overwrite && options.ifMatch != "" {
		return failf("Use either --overwrite or --if-match, not both.")
	}
	if err := validateR2HeaderValue("Content-Type", options.contentType); err != nil {
		return err
	}
	if err := validateR2ConditionalHeaders(options); err != nil {
		return err
	}
	ifNoneMatch := ""
	if operation == "put" && !options.overwrite && options.ifMatch == "" {
		ifNoneMatch = "*"
	}
	config, err := a.r2Configuration(options, true)
	if err != nil {
		return err
	}
	store, err := a.newR2Store(config)
	if err != nil {
		return err
	}
	result, err := store.Presign(a.ctx, r2PresignInput{
		Operation: operation, Bucket: bucket, Key: key,
		Expires: time.Duration(options.expires) * time.Second, ContentType: options.contentType,
		IfMatch: options.ifMatch, IfNoneMatch: ifNoneMatch,
	})
	if err != nil {
		return r2SDKError("presign "+operation, err)
	}
	now := time.Now
	if a.now != nil {
		now = a.now
	}
	if options.jsonOutput {
		return writeJSON(a.out, map[string]any{
			"method": result.Method, "url": result.URL, "headers": result.Headers,
			"expires_at": now().Add(time.Duration(options.expires) * time.Second).UTC().Format(time.RFC3339),
		}, a.terminal)
	}
	if _, err := fmt.Fprintln(a.out, result.URL); err != nil {
		return err
	}
	for _, name := range sortedR2Headers(result.Headers) {
		for _, value := range result.Headers.Values(name) {
			if r2HeaderHasControl(name) || r2HeaderHasControl(value) {
				return failf("R2 presign returned an invalid header containing control characters.")
			}
			if _, err := fmt.Fprintf(a.err, "Required header: %s: %s\n", name, value); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *App) r2PutSource(options r2Options) (string, int64, func(), error) {
	if options.dryRun && options.stdin {
		return "", -1, nil, nil
	}
	path := options.file
	cleanup := func() {}
	if options.stdin {
		spooled, remove, err := spoolR2Input(a.in)
		if err != nil {
			return "", 0, nil, err
		}
		path, cleanup = spooled, remove
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		cleanup()
		return "", 0, nil, failf("R2 upload file not found or not a regular file: %s", path)
	}
	return path, info.Size(), cleanup, nil
}

func spoolR2Input(reader io.Reader) (string, func(), error) {
	return spoolR2InputWithLimit(reader, maxR2SingleUpload)
}

func spoolR2InputWithLimit(reader io.Reader, maxBytes int64) (string, func(), error) {
	if maxBytes < 0 {
		return "", nil, fmt.Errorf("invalid R2 spool limit: %d", maxBytes)
	}
	file, err := os.CreateTemp("", "cf-r2-upload-*")
	if err != nil {
		return "", nil, err
	}
	path := file.Name()
	cleanup := func() { _ = os.Remove(path) }
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		cleanup()
		return "", nil, err
	}
	written, err := io.Copy(file, io.LimitReader(reader, maxBytes+1))
	if err != nil {
		_ = file.Close()
		cleanup()
		return "", nil, err
	}
	if written > maxBytes {
		_ = file.Close()
		cleanup()
		return "", nil, failf("R2 single-part uploads are limited to %d bytes; use an S3 multipart-capable tool for this input.", maxBytes)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		cleanup()
		return "", nil, err
	}
	if err := file.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}

func r2BucketAndKey(values []string, action string) (string, string, error) {
	if len(values) != 2 {
		return "", "", failf("Usage: %s r2 %s <bucket> <key> [options]", helpCommandName, action)
	}
	if err := validateR2Bucket(values[0]); err != nil {
		return "", "", err
	}
	if err := validateR2Key(values[1]); err != nil {
		return "", "", err
	}
	return values[0], values[1], nil
}

func validateR2Bucket(bucket string) error {
	if len(bucket) < 3 || len(bucket) > 63 || bucket[0] == '-' || bucket[len(bucket)-1] == '-' {
		return failf("Invalid R2 bucket name.")
	}
	for index := 0; index < len(bucket); index++ {
		character := bucket[index]
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return failf("Invalid R2 bucket name.")
		}
	}
	// These AWS-reserved aliases make the AWS SDK select non-R2 endpoint or
	// authentication behavior even when a custom endpoint is configured.
	for _, suffix := range []string{"-s3alias", "--ol-s3", "--x-s3", "--table-s3"} {
		if strings.HasSuffix(bucket, suffix) {
			return failf("Invalid R2 bucket name: the suffix %s is reserved by the S3 SDK.", suffix)
		}
	}
	return nil
}

func validateR2Key(key string) error {
	if key == "" || strings.ContainsRune(key, '\x00') {
		return failf("Invalid R2 object key.")
	}
	if len([]byte(key)) > 1024 {
		return failf("R2 object keys must not exceed 1024 bytes.")
	}
	return nil
}

func normalizeR2Range(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if !strings.HasPrefix(value, "bytes=") {
		value = "bytes=" + value
	}
	raw := strings.TrimPrefix(value, "bytes=")
	if strings.Contains(raw, ",") {
		return "", failf("--range supports one byte range.")
	}
	start, end, ok := strings.Cut(raw, "-")
	if !ok || (start == "" && end == "") {
		return "", failf("--range must use START-END, START-, or -SUFFIX form.")
	}
	parse := func(raw string) (uint64, bool) {
		if raw == "" {
			return 0, true
		}
		value, err := strconv.ParseUint(raw, 10, 64)
		return value, err == nil
	}
	startValue, startOK := parse(start)
	endValue, endOK := parse(end)
	if !startOK || !endOK || start == "" && endValue == 0 || start != "" && end != "" && endValue < startValue {
		return "", failf("--range must use a valid byte range.")
	}
	return value, nil
}

func normalizeR2StorageClass(value string) (string, error) {
	switch strings.ToLower(strings.ReplaceAll(value, "_", "-")) {
	case "", "standard":
		if value == "" {
			return "", nil
		}
		return "STANDARD", nil
	case "standard-ia", "infrequent-access", "infrequentaccess":
		return "STANDARD_IA", nil
	default:
		return "", failf("--storage-class must be standard or infrequent-access.")
	}
}

func validateR2PutHeaders(options r2Options) error {
	for _, header := range [][2]string{
		{"Content-Type", options.contentType}, {"Cache-Control", options.cacheControl},
		{"Content-Disposition", options.contentDisposition}, {"Content-Encoding", options.contentEncoding},
		{"Content-Language", options.contentLanguage},
	} {
		if err := validateR2HeaderValue(header[0], header[1]); err != nil {
			return err
		}
	}
	if err := validateR2ConditionalHeaders(options); err != nil {
		return err
	}
	metadataBytes := 0
	for key, value := range options.metadata {
		metadataBytes += len(key) + len(value)
	}
	if metadataBytes > maxR2MetadataBytes {
		return failf("R2 metadata exceeds %d bytes.", maxR2MetadataBytes)
	}
	return nil
}

func validateR2ConditionalHeaders(options r2Options) error {
	if err := validateR2HeaderValue("If-Match", options.ifMatch); err != nil {
		return err
	}
	return validateR2HeaderValue("If-None-Match", options.ifNoneMatch)
}

func validateR2HeaderValue(name, value string) error {
	if strings.ContainsAny(value, "\r\n") {
		return failf("R2 %s must not contain newlines.", name)
	}
	if r2HeaderHasControl(value) {
		return failf("R2 %s must not contain control characters.", name)
	}
	return nil
}

func r2HeaderHasControl(value string) bool {
	for _, character := range value {
		if unicode.IsControl(character) {
			return true
		}
	}
	return false
}

func (a *App) confirmR2(prompt string) (bool, error) {
	if _, err := fmt.Fprintf(a.err, "%s [y/N] ", prompt); err != nil {
		return false, err
	}
	answer, err := bufio.NewReader(a.in).ReadString('\n')
	if err != nil {
		_, _ = fmt.Fprintln(a.err)
		return false, failf("Confirmation input is unavailable; rerun with --yes for non-interactive use.")
	}
	answer = strings.TrimSuffix(strings.TrimSuffix(answer, "\n"), "\r")
	switch answer {
	case "y", "Y", "yes", "Yes", "YES":
		return true, nil
	default:
		_, err := fmt.Fprintln(a.err, "Cancelled.")
		return false, err
	}
}

func writeR2ObjectInfo(writer io.Writer, info r2ObjectInfo) error {
	fields := [][2]string{
		{"bucket", r2Text(info.Bucket)}, {"key", r2Text(info.Key)}, {"size", strconv.FormatInt(info.Size, 10)},
		{"last_modified", info.LastModified}, {"etag", r2Text(info.ETag)}, {"storage_class", info.StorageClass},
		{"content_type", r2Text(info.ContentType)}, {"cache_control", r2Text(info.CacheControl)},
		{"content_disposition", r2Text(info.ContentDisposition)}, {"content_encoding", r2Text(info.ContentEncoding)},
		{"content_language", r2Text(info.ContentLanguage)},
	}
	for _, field := range fields {
		if field[1] == "" || field[1] == `""` && field[0] != "key" && field[0] != "bucket" {
			continue
		}
		if _, err := fmt.Fprintf(writer, "%s\t%s\n", field[0], field[1]); err != nil {
			return err
		}
	}
	keys := make([]string, 0, len(info.Metadata))
	for key := range info.Metadata {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, err := fmt.Fprintf(writer, "metadata.%s\t%s\n", r2Text(key), r2Text(info.Metadata[key])); err != nil {
			return err
		}
	}
	return nil
}

func r2Text(value string) string { return strconv.QuoteToGraphic(value) }

func r2URI(bucket, key string) string {
	if key == "" {
		return r2Text("s3://" + bucket)
	}
	return r2Text("s3://" + bucket + "/" + key)
}

type r2JSONArraySpool struct {
	file     *os.File
	first    bool
	written  int64
	maxBytes int64
}

func writeR2JSONArray(writer io.Writer, fetch func(func(any) error) error, operation string) error {
	return writeR2JSONArrayWithLimit(writer, fetch, operation, maxR2JSONOutput)
}

func writeR2JSONArrayWithLimit(writer io.Writer, fetch func(func(any) error) error, operation string, maxBytes int64) error {
	if maxBytes < 3 {
		return fmt.Errorf("invalid R2 JSON output limit: %d", maxBytes)
	}
	file, err := os.CreateTemp("", "cf-r2-json-*")
	if err != nil {
		return err
	}
	path := file.Name()
	defer os.Remove(path)
	spool := &r2JSONArraySpool{file: file, first: true, maxBytes: maxBytes}
	if err := spool.write([]byte("[")); err != nil {
		file.Close()
		return err
	}
	if err := fetch(spool.append); err != nil {
		file.Close()
		if errors.Is(err, errR2JSONOutputLimit) {
			return failf("R2 JSON output exceeded %d bytes; use text output or reduce the result set.", maxBytes)
		}
		return r2SDKError(operation, err)
	}
	if err := spool.write([]byte("]\n")); err != nil {
		file.Close()
		if errors.Is(err, errR2JSONOutputLimit) {
			return failf("R2 JSON output exceeded %d bytes; use text output or reduce the result set.", maxBytes)
		}
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		file.Close()
		return err
	}
	_, copyErr := io.Copy(writer, file)
	closeErr := file.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func (s *r2JSONArraySpool) append(value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if !s.first {
		if err := s.write([]byte(",")); err != nil {
			return err
		}
	}
	s.first = false
	return s.write(data)
}

func (s *r2JSONArraySpool) write(data []byte) error {
	if int64(len(data)) > s.maxBytes-s.written {
		return errR2JSONOutputLimit
	}
	written, err := s.file.Write(data)
	s.written += int64(written)
	return err
}
