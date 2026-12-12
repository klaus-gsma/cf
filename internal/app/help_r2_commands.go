package app

import "strings"

func r2CommandHelp() map[string]commandHelp {
	account := helpOption{Forms: []string{"--account", "--account-id"}, Value: "<id>", Brief: "Use the 32-character account ID.", Description: "32-character Cloudflare account ID; account names are not resolved. Defaults to CF_R2_ACCOUNT_ID, R2_ACCOUNT_ID, then CF_ACCOUNT_ID."}
	jurisdiction := helpOption{Forms: []string{"--jurisdiction"}, Value: "<default|eu|fedramp>", Brief: "Choose the R2 jurisdiction.", Description: "R2 jurisdiction; defaults to CF_R2_JURISDICTION, then R2_JURISDICTION, then default."}
	retry := helpOption{Forms: []string{"--retry"}, Value: "<count>", Brief: "Retry 0 to 20 times (default 2).", Description: "Retries after the initial request, from 0 to 20. Defaults to CF_R2_RETRIES or 2."}
	jsonOutput := helpOption{Forms: []string{"--json"}, Description: "Print the result as JSON."}
	terminator := helpOption{Forms: []string{"--"}, Brief: "Treat remaining arguments as literals.", Description: "Stop parsing options; subsequent arguments are literal values, including keys beginning with a hyphen."}
	ifMatch := helpOption{Forms: []string{"--if-match"}, Value: "<etag>", Brief: "Require a matching object ETag.", Description: "Perform the operation only when the object's ETag matches this value."}
	ifNoneMatch := helpOption{Forms: []string{"--if-none-match"}, Value: "<etag>", Brief: "Read only if the ETag differs.", Description: "Perform the read only when the object's ETag does not match this value."}
	dryRun := helpOption{Forms: []string{"--dry-run", "-n"}, Brief: "Preview offline without S3 credentials.", Description: "Validate and print the plan without loading S3 credentials, signing a request, reading stdin, or making a network call."}
	overwrite := helpOption{Forms: []string{"--overwrite"}, Brief: "Allow unconditional replacement.", Description: "Allow replacing an existing object; mutually exclusive with --if-match."}
	contentType := helpOption{Forms: []string{"--content-type"}, Value: "<type>", Description: "Set the object's Content-Type, for example image/png."}
	expires := helpOption{Forms: []string{"--expires"}, Value: "<seconds>", Brief: "URL lifetime in seconds (default 3600).", Description: "URL lifetime from 1 to 604800 seconds (seven days); default: 3600."}
	common := func(extra ...helpOption) []helpOption {
		return append([]helpOption{account, jurisdiction, retry}, append(extra, terminator)...)
	}
	presignOptions := func(extra ...helpOption) []helpOption {
		return append([]helpOption{account, jurisdiction, expires, jsonOutput}, append(extra, terminator)...)
	}
	const credentials = `Authentication:
  Set CF_R2_ACCESS_KEY_ID and CF_R2_SECRET_ACCESS_KEY, or the matching
  R2_ACCESS_KEY_ID/R2_SECRET_ACCESS_KEY or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY
  pair, in that precedence order. A partially configured family is an error.
  Use the matching *_SESSION_TOKEN for temporary credentials. CF_API_TOKEN
  cannot authenticate R2's S3 API. Requests use SigV4 in region auto.
`
	const objectArguments = `Arguments:
  <bucket>  Existing bucket name: 3-63 lowercase letters, digits, or hyphens;
            no leading/trailing hyphen or AWS-reserved S3 alias suffix.
  <key>     Exact object key, at most 1024 bytes; quote spaces and shell metacharacters.
`
	const presignDetails = `The URL is signed locally without a request to R2. Anyone holding it can
perform the selected operation until expiry. The URL uses the R2 S3 endpoint;
it cannot be used on a custom domain. Text output writes the URL to stdout and
required request headers to stderr. --json includes the method, URL, headers,
and expiry time. Send all required headers when using the URL.

Cloudflare documentation:
  https://developers.cloudflare.com/r2/api/s3/presigned-urls/
`
	topics := map[string]commandHelp{
		"r2": {
			Summary:  "Manage R2 buckets and objects with the S3 API.",
			Notes:    []string{"Use CF_R2_ACCESS_KEY_ID and CF_R2_SECRET_ACCESS_KEY for S3 access."},
			Usage:    []string{"cf r2 <command> [options]"},
			Details:  credentials,
			Examples: []string{"cf r2 buckets", "cf r2 list media --prefix images/"},
		},
		"r2 buckets": {
			Summary: "List buckets accessible with your S3 credentials.",
			Usage:   []string{"cf r2 buckets [options]"},
			Aliases: []string{"bucket"}, Options: common(jsonOutput),
			Details:  "With no --json, output contains each bucket's name and creation time.\n\n" + credentials,
			Examples: []string{"cf r2 buckets", "cf r2 buckets --jurisdiction eu --json"},
		},
		"r2 list": {
			Summary: "List objects and grouped prefixes in an R2 bucket.",
			Usage:   []string{"cf r2 list <bucket> [options]"}, Aliases: []string{"ls"},
			Options: common(
				helpOption{Forms: []string{"--prefix"}, Value: "<prefix>", Description: "Return keys beginning with this prefix; default: all keys."},
				helpOption{Forms: []string{"--delimiter"}, Value: "<delimiter>", Brief: "Group prefixes by delimiter, such as /.", Description: "Group matching key names into common prefixes, for example / for directory-like listings."},
				helpOption{Forms: []string{"--start-after"}, Value: "<key>", Description: "Start listing after this key."},
				helpOption{Forms: []string{"--limit"}, Value: "<count>", Brief: "Limit total objects and groups returned.", Description: "Positive maximum number of entries, counting objects and common prefixes; default: no limit."},
				jsonOutput),
			Details:  "Automatically reads successive pages until the listing or --limit is exhausted.\nText rows distinguish prefixes from objects and include object size, modification\ntime, ETag, storage class, and key. --json returns an array of entries.\n\n" + credentials,
			Examples: []string{"cf r2 list media --prefix images/ --delimiter /", "cf r2 list media --limit 100 --json"},
		},
		"r2 head": {
			Summary:  "Inspect object metadata without downloading it.",
			Usage:    []string{"cf r2 head <bucket> <key> [options]"},
			Options:  common(ifMatch, ifNoneMatch, jsonOutput),
			Details:  objectArguments + "\nReturns object size, ETag, content headers, storage class, and metadata.\n\n" + credentials,
			Examples: []string{"cf r2 head media images/logo.png --json"},
		},
		"r2 get": {
			Summary: "Download an object's bytes to stdout or a local file.",
			Notes:   []string{"--output replaces an existing file after a successful download."},
			Usage:   []string{"cf r2 get <bucket> <key> [options]"},
			Options: common(
				helpOption{Forms: []string{"--output", "-o"}, Value: "<file|->", Brief: "Write to a file or stdout (-).", Description: "Output destination; omitted or - streams bytes to stdout. File output is replaced atomically after a complete download."},
				helpOption{Forms: []string{"--range"}, Value: "<range>", Brief: "Read START-END, START- or -SUFFIX.", Description: "One byte range: START-END, START-, or -SUFFIX, optionally prefixed by bytes=."},
				ifMatch, ifNoneMatch),
			Details:  objectArguments + "\nOutput preserves the object's bytes, including binary content.\n\n" + credentials,
			Examples: []string{"cf r2 get media images/logo.png --output logo.png", "cf r2 get media archive.bin --range 0-1023 --output first-kib.bin"},
		},
		"r2 put": {
			Summary: "Upload one object from a local file or stdin.",
			Notes: []string{
				"Existing keys are protected by default. Use --if-match for a safe update.",
				"--overwrite replaces any object at that key without checking its ETag.",
			},
			Usage: []string{"cf r2 put <bucket> <key> (--file <path>|--stdin) [options]"},
			Options: common(
				helpOption{Forms: []string{"--file", "--path"}, Value: "<path>", Brief: "Read from a local file.", Description: "Read bytes from a regular local file; exactly one of --file/--path and --stdin is required."},
				helpOption{Forms: []string{"--stdin"}, Brief: "Read from stdin instead of a file.", Description: "Read bytes from stdin; mutually exclusive with --file/--path. Input is spooled to a private temporary file."},
				contentType,
				helpOption{Forms: []string{"--cache-control"}, Value: "<value>", Description: "Set the Cache-Control header."},
				helpOption{Forms: []string{"--content-disposition"}, Value: "<value>", Description: "Set the Content-Disposition header, for example attachment."},
				helpOption{Forms: []string{"--content-encoding"}, Value: "<value>", Description: "Set the Content-Encoding header, for example gzip; does not compress the input."},
				helpOption{Forms: []string{"--content-language"}, Value: "<value>", Description: "Set the Content-Language header."},
				helpOption{Forms: []string{"--metadata"}, Value: "<key=value>", Brief: "Add metadata. Repeat for more keys.", Description: "Add user metadata; repeatable. The last value for a repeated key wins. Keys and values together must fit within 8192 bytes."},
				helpOption{Forms: []string{"--storage-class"}, Value: "<standard|infrequent-access>", Brief: "Choose standard or infrequent access.", Description: "Set storage class; when omitted, use the service default. STANDARD_IA and standard-ia are also accepted."},
				overwrite, ifMatch, dryRun, jsonOutput),
			Details: objectArguments + `
By default, upload succeeds only if the key does not already exist, using
If-None-Match: *. --overwrite permits unconditional replacement; --if-match
permits an atomic update only when the current ETag matches. These two options
cannot be combined. Uploads use a single S3 request and are limited to
5363466240 bytes (5 GiB minus 5 MiB); use a multipart-capable tool for larger files.
--dry-run still requires an account ID and validates a file source, but does
not read stdin or require credentials.

` + credentials,
			Examples: []string{"cf r2 put media images/logo.png --file logo.png --overwrite --dry-run", "cf r2 put media images/logo.png --file logo.png --content-type image/png", "cat document.txt | cf r2 put media document.txt --stdin --content-type text/plain"},
		},
		"r2 delete": {
			Summary: "Delete one object after confirmation.",
			Usage:   []string{"cf r2 delete <bucket> <key> [options]"}, Aliases: []string{"del", "rm"},
			Options:  common(dryRun, helpOption{Forms: []string{"--yes", "-y"}, Brief: "Skip the prompt. Excludes --dry-run.", Description: "Skip the deletion confirmation; mutually exclusive with --dry-run."}, jsonOutput),
			Details:  objectArguments + "\nPrompts before deletion unless --yes is given. --dry-run validates the account\nand object and prints the plan without loading credentials or making a request.\n\n" + credentials,
			Examples: []string{"cf r2 delete media images/old.png --dry-run", "cf r2 delete media images/old.png --yes"},
		},
		"r2 presign": {
			Summary:  "Generate a temporary URL for one R2 object operation.",
			Notes:    []string{"Anyone with the URL can use it until it expires."},
			Usage:    []string{"cf r2 presign <get|head|put|delete> <bucket> <key> [options]"},
			Details:  presignDetails,
			Examples: []string{"cf r2 presign get media images/logo.png --expires 300"},
		},
	}
	for _, operation := range []string{"get", "head", "delete", "put"} {
		details := objectArguments + "\n" + presignDetails + "\n" + credentials
		notes := []string{"Anyone with the URL can use it until it expires."}
		options := presignOptions()
		if operation == "put" {
			notes = append(notes, "By default the upload must include the If-None-Match: * header.")
			putContentType := contentType
			putContentType.Description = "Sign this Content-Type; the client using the URL must send the same header."
			options = presignOptions(putContentType, overwrite, ifMatch)
			details += "\nThe default PUT URL requires If-None-Match: * so it cannot overwrite an object.\nUse --overwrite for unconditional replacement or --if-match for a conditional\nupdate; these options cannot be combined.\n"
		}
		topics["r2 presign "+operation] = commandHelp{
			Summary: "Sign a temporary " + strings.ToUpper(operation) + " URL for one R2 object.",
			Notes:   notes,
			Usage:   []string{"cf r2 presign " + operation + " <bucket> <key> [options]"},
			Options: options, Details: details,
			Examples: []string{"cf r2 presign " + operation + " media images/logo.png --expires 3600 --json"},
		}
	}
	return topics
}
