package app

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsretry "github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

type r2ClientConfig struct {
	AccountID       string
	Jurisdiction    string
	Endpoint        string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Retries         int
	httpClient      aws.HTTPClient
}

type r2BucketInfo struct {
	Name      string `json:"name"`
	CreatedAt string `json:"created_at,omitempty"`
}

type r2ListInput struct {
	Bucket     string
	Prefix     string
	Delimiter  string
	StartAfter string
	Limit      int
}

type r2ListEntry struct {
	Type         string `json:"type"`
	Key          string `json:"key,omitempty"`
	Prefix       string `json:"prefix,omitempty"`
	Size         int64  `json:"size,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
	ETag         string `json:"etag,omitempty"`
	StorageClass string `json:"storage_class,omitempty"`
}

type r2ObjectInput struct {
	Bucket      string
	Key         string
	Range       string
	IfMatch     string
	IfNoneMatch string
}

type r2ObjectInfo struct {
	Bucket             string            `json:"bucket"`
	Key                string            `json:"key"`
	Size               int64             `json:"size"`
	LastModified       string            `json:"last_modified,omitempty"`
	ETag               string            `json:"etag,omitempty"`
	StorageClass       string            `json:"storage_class,omitempty"`
	ContentType        string            `json:"content_type,omitempty"`
	CacheControl       string            `json:"cache_control,omitempty"`
	ContentDisposition string            `json:"content_disposition,omitempty"`
	ContentEncoding    string            `json:"content_encoding,omitempty"`
	ContentLanguage    string            `json:"content_language,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
}

type r2GetResult struct {
	Body io.ReadCloser
	Info r2ObjectInfo
}

type r2PutInput struct {
	Bucket             string
	Key                string
	Path               string
	Size               int64
	ContentType        string
	CacheControl       string
	ContentDisposition string
	ContentEncoding    string
	ContentLanguage    string
	Metadata           map[string]string
	StorageClass       string
	IfMatch            string
	IfNoneMatch        string
}

type r2PutResult struct {
	ETag      string `json:"etag,omitempty"`
	VersionID string `json:"version_id,omitempty"`
}

type r2PresignInput struct {
	Operation   string
	Bucket      string
	Key         string
	Expires     time.Duration
	ContentType string
	IfMatch     string
	IfNoneMatch string
}

type r2PresignResult struct {
	Method  string
	URL     string
	Headers http.Header
}

type r2Store interface {
	ListBuckets(context.Context, func(r2BucketInfo) error) error
	ListObjects(context.Context, r2ListInput, func(r2ListEntry) error) error
	HeadObject(context.Context, r2ObjectInput) (r2ObjectInfo, error)
	GetObject(context.Context, r2ObjectInput) (r2GetResult, error)
	PutObject(context.Context, r2PutInput) (r2PutResult, error)
	DeleteObject(context.Context, r2ObjectInput) error
	Presign(context.Context, r2PresignInput) (r2PresignResult, error)
}

type r2StoreFactory func(r2ClientConfig) (r2Store, error)

type r2SDKStore struct {
	client  *s3.Client
	presign *s3.PresignClient
}

func newR2SDKStore(config r2ClientConfig) (r2Store, error) {
	if config.Endpoint == "" || config.AccessKeyID == "" || config.SecretAccessKey == "" {
		return nil, fmt.Errorf("incomplete R2 client configuration")
	}
	httpClient := config.httpClient
	if httpClient == nil {
		httpClient = newR2HTTPClient()
	}
	credentials := aws.Credentials{
		AccessKeyID:     config.AccessKeyID,
		SecretAccessKey: config.SecretAccessKey,
		SessionToken:    config.SessionToken,
		Source:          "cf R2",
	}
	awsConfig := aws.Config{
		Region: "auto",
		Credentials: aws.NewCredentialsCache(aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return credentials, nil
		})),
		HTTPClient: httpClient,
		Retryer: func() aws.Retryer {
			return awsretry.NewStandard(func(options *awsretry.StandardOptions) {
				options.MaxAttempts = config.Retries + 1
			})
		},
		// R2 implements the S3 checksum fields it documents. Do not opt into SDK-
		// generated optional checksums that may be newer than R2's compatibility
		// surface; callers can add explicit checksum support in a later command.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}
	client := s3.NewFromConfig(awsConfig, func(options *s3.Options) {
		options.BaseEndpoint = aws.String(config.Endpoint)
		// R2 exposes one account-scoped S3 endpoint. Force path-style requests and
		// disable AWS-only endpoint/auth features so bucket-looking input cannot
		// redirect endpoint resolution or trigger S3 Express session discovery.
		options.UsePathStyle = true
		options.DisableMultiRegionAccessPoints = true
		options.DisableS3ExpressSessionAuth = aws.Bool(true)
	})
	return &r2SDKStore{client: client, presign: s3.NewPresignClient(client)}, nil
}

func newR2HTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.ResponseHeaderTimeout = 30 * time.Second
	transport.ExpectContinueTimeout = time.Second
	transport.IdleConnTimeout = 90 * time.Second
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// R2 ListBuckets uses ListObjectsV2 pagination. The SDK only decodes
// ContinuationToken, which R2 uses to echo the token from the request.
// Capture one page as the SDK reads it so it still handles buckets and errors.
type r2BucketPage struct {
	body   bytes.Buffer
	header http.Header
}

func (p *r2BucketPage) BeforeDeserialization(_ context.Context, in *smithyhttp.InterceptorContext) error {
	response := in.Response
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil
	}
	p.body.Reset()
	p.header = response.Header
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.TeeReader(response.Body, &p.body), response.Body}
	return nil
}

func (p *r2BucketPage) continuation() (next string, extended bool, err error) {
	var fields struct {
		IsTruncated           []string
		NextContinuationToken []string
	}
	if err := xml.Unmarshal(p.body.Bytes(), &fields); err != nil {
		return "", false, fmt.Errorf("invalid bucket list XML: %w", err)
	}
	flags, tokens := fields.IsTruncated, fields.NextContinuationToken
	for key, values := range p.header {
		switch strings.ToLower(key) {
		case "cf-is-truncated":
			flags = append(flags, values...)
		case "cf-next-continuation-token":
			tokens = append(tokens, values...)
		}
	}
	if len(flags) == 0 && len(tokens) == 0 {
		return "", false, nil
	}
	for i, token := range tokens {
		if i > 0 && token != next {
			return "", true, fmt.Errorf("conflicting R2 bucket continuation tokens")
		}
		next = token
	}
	for _, flag := range flags {
		truncated, err := strconv.ParseBool(strings.TrimSpace(flag))
		if err != nil || truncated != (next != "") {
			return "", true, fmt.Errorf("inconsistent R2 bucket truncation flag and continuation token")
		}
	}
	return next, true, nil
}

type r2ContinuationTokens map[string]bool

func (seen r2ContinuationTokens) advance(token string) error {
	if strings.TrimSpace(token) == "" || seen[token] {
		return fmt.Errorf("invalid or repeated R2 continuation token")
	}
	seen[token] = true
	return nil
}

func (s *r2SDKStore) ListBuckets(ctx context.Context, visit func(r2BucketInfo) error) error {
	var request s3.ListBucketsInput
	var extended bool
	seen := make(r2ContinuationTokens)
	for {
		var metadata r2BucketPage
		page, err := s.client.ListBuckets(ctx, &request, func(options *s3.Options) {
			options.Interceptors.AddBeforeDeserialization(&metadata)
		})
		if err != nil {
			return err
		}
		next, hasExtension, err := metadata.continuation()
		if err != nil {
			return err
		}
		// An R2 final page can omit both extension fields and still echo the
		// supplied token. Only use the SDK's token for plain S3 responses.
		extended = extended || hasExtension
		if !extended {
			next = aws.ToString(page.ContinuationToken)
		} else if echo := aws.ToString(page.ContinuationToken); echo != "" && echo != aws.ToString(request.ContinuationToken) {
			return fmt.Errorf("R2 bucket list echoed a different continuation token")
		}
		if next != "" {
			if err := seen.advance(next); err != nil {
				return err
			}
		}
		for _, bucket := range page.Buckets {
			item := r2BucketInfo{Name: aws.ToString(bucket.Name)}
			if bucket.CreationDate != nil {
				item.CreatedAt = bucket.CreationDate.UTC().Format(time.RFC3339Nano)
			}
			if err := visit(item); err != nil {
				return err
			}
		}
		if next == "" {
			return nil
		}
		request.ContinuationToken = aws.String(next)
	}
}

func (s *r2SDKStore) ListObjects(ctx context.Context, input r2ListInput, visit func(r2ListEntry) error) error {
	if err := validateR2Bucket(input.Bucket); err != nil {
		return err
	}
	request := &s3.ListObjectsV2Input{Bucket: aws.String(input.Bucket)}
	if input.Prefix != "" {
		request.Prefix = aws.String(input.Prefix)
	}
	if input.Delimiter != "" {
		request.Delimiter = aws.String(input.Delimiter)
	}
	if input.StartAfter != "" {
		request.StartAfter = aws.String(input.StartAfter)
	}
	pageSize := int32(1000)
	if input.Limit > 0 && input.Limit < int(pageSize) {
		pageSize = int32(input.Limit)
	}
	paginator := s3.NewListObjectsV2Paginator(s.client, request, func(options *s3.ListObjectsV2PaginatorOptions) {
		options.Limit = pageSize
	})
	visited := 0
	seen := make(r2ContinuationTokens)
	var supplied string
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return err
		}
		// Validate before either visitor can emit a duplicate row or satisfy
		// --limit on a page with broken continuation metadata.
		if echo := aws.ToString(page.ContinuationToken); echo != "" && echo != supplied {
			return fmt.Errorf("R2 object list echoed a different continuation token")
		}
		next := aws.ToString(page.NextContinuationToken)
		if aws.ToBool(page.IsTruncated) {
			if err := seen.advance(next); err != nil {
				return err
			}
		} else if next != "" {
			return fmt.Errorf("inconsistent R2 object truncation flag and continuation token")
		}
		supplied = next
		for _, prefix := range page.CommonPrefixes {
			if err := visit(r2ListEntry{Type: "prefix", Prefix: aws.ToString(prefix.Prefix)}); err != nil {
				return err
			}
			visited++
			if input.Limit > 0 && visited >= input.Limit {
				return nil
			}
		}
		for _, object := range page.Contents {
			item := r2ListEntry{
				Type: "object", Key: aws.ToString(object.Key), Size: aws.ToInt64(object.Size),
				ETag: aws.ToString(object.ETag), StorageClass: string(object.StorageClass),
			}
			if object.LastModified != nil {
				item.LastModified = object.LastModified.UTC().Format(time.RFC3339Nano)
			}
			if err := visit(item); err != nil {
				return err
			}
			visited++
			if input.Limit > 0 && visited >= input.Limit {
				return nil
			}
		}
	}
	return nil
}

func (s *r2SDKStore) HeadObject(ctx context.Context, input r2ObjectInput) (r2ObjectInfo, error) {
	if err := validateR2Bucket(input.Bucket); err != nil {
		return r2ObjectInfo{}, err
	}
	request := &s3.HeadObjectInput{Bucket: aws.String(input.Bucket), Key: aws.String(input.Key)}
	applyR2ObjectConditionsHead(request, input)
	output, err := s.client.HeadObject(ctx, request)
	if err != nil {
		return r2ObjectInfo{}, err
	}
	return r2InfoFromHead(input.Bucket, input.Key, output), nil
}

func (s *r2SDKStore) GetObject(ctx context.Context, input r2ObjectInput) (r2GetResult, error) {
	if err := validateR2Bucket(input.Bucket); err != nil {
		return r2GetResult{}, err
	}
	request := &s3.GetObjectInput{Bucket: aws.String(input.Bucket), Key: aws.String(input.Key)}
	if input.Range != "" {
		request.Range = aws.String(input.Range)
	}
	if input.IfMatch != "" {
		request.IfMatch = aws.String(input.IfMatch)
	}
	if input.IfNoneMatch != "" {
		request.IfNoneMatch = aws.String(input.IfNoneMatch)
	}
	output, err := s.client.GetObject(ctx, request)
	if err != nil {
		return r2GetResult{}, err
	}
	return r2GetResult{Body: output.Body, Info: r2InfoFromGet(input.Bucket, input.Key, output)}, nil
}

func (s *r2SDKStore) PutObject(ctx context.Context, input r2PutInput) (r2PutResult, error) {
	if err := validateR2Bucket(input.Bucket); err != nil {
		return r2PutResult{}, err
	}
	file, err := os.Open(input.Path)
	if err != nil {
		return r2PutResult{}, err
	}
	defer file.Close()
	request := &s3.PutObjectInput{
		Bucket: aws.String(input.Bucket), Key: aws.String(input.Key), Body: file,
		ContentLength: aws.Int64(input.Size), Metadata: input.Metadata,
	}
	if input.ContentType != "" {
		request.ContentType = aws.String(input.ContentType)
	}
	if input.CacheControl != "" {
		request.CacheControl = aws.String(input.CacheControl)
	}
	if input.ContentDisposition != "" {
		request.ContentDisposition = aws.String(input.ContentDisposition)
	}
	if input.ContentEncoding != "" {
		request.ContentEncoding = aws.String(input.ContentEncoding)
	}
	if input.ContentLanguage != "" {
		request.ContentLanguage = aws.String(input.ContentLanguage)
	}
	if input.StorageClass != "" {
		request.StorageClass = types.StorageClass(input.StorageClass)
	}
	if input.IfMatch != "" {
		request.IfMatch = aws.String(input.IfMatch)
	}
	if input.IfNoneMatch != "" {
		request.IfNoneMatch = aws.String(input.IfNoneMatch)
	}
	output, err := s.client.PutObject(ctx, request)
	if err != nil {
		return r2PutResult{}, err
	}
	return r2PutResult{ETag: aws.ToString(output.ETag), VersionID: aws.ToString(output.VersionId)}, nil
}

func (s *r2SDKStore) DeleteObject(ctx context.Context, input r2ObjectInput) error {
	if err := validateR2Bucket(input.Bucket); err != nil {
		return err
	}
	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(input.Bucket), Key: aws.String(input.Key),
	})
	return err
}

func (s *r2SDKStore) Presign(ctx context.Context, input r2PresignInput) (r2PresignResult, error) {
	if err := validateR2Bucket(input.Bucket); err != nil {
		return r2PresignResult{}, err
	}
	option := func(options *s3.PresignOptions) { options.Expires = input.Expires }
	var result *r2PresignResult
	setResult := func(method, rawURL string, headers http.Header) {
		clone := headers.Clone()
		result = &r2PresignResult{Method: method, URL: rawURL, Headers: clone}
	}
	switch input.Operation {
	case "get":
		output, err := s.presign.PresignGetObject(ctx, &s3.GetObjectInput{
			Bucket: aws.String(input.Bucket), Key: aws.String(input.Key),
		}, option)
		if err != nil {
			return r2PresignResult{}, err
		}
		setResult(output.Method, output.URL, output.SignedHeader)
	case "put":
		request := &s3.PutObjectInput{Bucket: aws.String(input.Bucket), Key: aws.String(input.Key)}
		if input.ContentType != "" {
			request.ContentType = aws.String(input.ContentType)
		}
		if input.IfMatch != "" {
			request.IfMatch = aws.String(input.IfMatch)
		}
		if input.IfNoneMatch != "" {
			request.IfNoneMatch = aws.String(input.IfNoneMatch)
		}
		presignOptions := []func(*s3.PresignOptions){option}
		if input.ContentType != "" {
			presignOptions = append(presignOptions, withR2PresignContentType(input.ContentType))
		}
		output, err := s.presign.PresignPutObject(ctx, request, presignOptions...)
		if err != nil {
			return r2PresignResult{}, err
		}
		setResult(output.Method, output.URL, output.SignedHeader)
	case "head":
		output, err := s.presign.PresignHeadObject(ctx, &s3.HeadObjectInput{
			Bucket: aws.String(input.Bucket), Key: aws.String(input.Key),
		}, option)
		if err != nil {
			return r2PresignResult{}, err
		}
		setResult(output.Method, output.URL, output.SignedHeader)
	case "delete":
		output, err := s.presign.PresignDeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: aws.String(input.Bucket), Key: aws.String(input.Key),
		}, option)
		if err != nil {
			return r2PresignResult{}, err
		}
		setResult(output.Method, output.URL, output.SignedHeader)
	default:
		return r2PresignResult{}, fmt.Errorf("unsupported R2 presign operation %q", input.Operation)
	}
	return *result, nil
}

// PresignPutObject removes Content-Type when its synthetic request has no
// body. Restore an explicitly requested type after that SDK middleware runs,
// so SigV4 genuinely covers the header without constraining upload length.
func withR2PresignContentType(contentType string) func(*s3.PresignOptions) {
	return func(options *s3.PresignOptions) {
		options.ClientOptions = append(options.ClientOptions, func(clientOptions *s3.Options) {
			clientOptions.APIOptions = append(clientOptions.APIOptions, func(stack *middleware.Stack) error {
				restore := middleware.BuildMiddlewareFunc("RestoreR2PresignContentType", func(
					ctx context.Context, input middleware.BuildInput, next middleware.BuildHandler,
				) (middleware.BuildOutput, middleware.Metadata, error) {
					request, ok := input.Request.(*smithyhttp.Request)
					if !ok {
						return middleware.BuildOutput{}, middleware.Metadata{}, fmt.Errorf("unknown R2 presign transport type %T", input.Request)
					}
					request.Header.Set("Content-Type", contentType)
					return next.HandleBuild(ctx, input)
				})
				return stack.Build.Insert(restore, "RemoveContentTypeHeader", middleware.After)
			})
		})
	}
}

func applyR2ObjectConditionsHead(request *s3.HeadObjectInput, input r2ObjectInput) {
	if input.IfMatch != "" {
		request.IfMatch = aws.String(input.IfMatch)
	}
	if input.IfNoneMatch != "" {
		request.IfNoneMatch = aws.String(input.IfNoneMatch)
	}
}

func r2InfoFromHead(bucket, key string, output *s3.HeadObjectOutput) r2ObjectInfo {
	info := r2ObjectInfo{
		Bucket: bucket, Key: key, Size: aws.ToInt64(output.ContentLength),
		ETag: aws.ToString(output.ETag), StorageClass: string(output.StorageClass),
		ContentType: aws.ToString(output.ContentType), CacheControl: aws.ToString(output.CacheControl),
		ContentDisposition: aws.ToString(output.ContentDisposition), ContentEncoding: aws.ToString(output.ContentEncoding),
		ContentLanguage: aws.ToString(output.ContentLanguage), Metadata: cloneStringMap(output.Metadata),
	}
	if output.LastModified != nil {
		info.LastModified = output.LastModified.UTC().Format(time.RFC3339Nano)
	}
	return info
}

func r2InfoFromGet(bucket, key string, output *s3.GetObjectOutput) r2ObjectInfo {
	info := r2ObjectInfo{
		Bucket: bucket, Key: key, Size: aws.ToInt64(output.ContentLength),
		ETag: aws.ToString(output.ETag), StorageClass: string(output.StorageClass),
		ContentType: aws.ToString(output.ContentType), CacheControl: aws.ToString(output.CacheControl),
		ContentDisposition: aws.ToString(output.ContentDisposition), ContentEncoding: aws.ToString(output.ContentEncoding),
		ContentLanguage: aws.ToString(output.ContentLanguage), Metadata: cloneStringMap(output.Metadata),
	}
	if output.LastModified != nil {
		info.LastModified = output.LastModified.UTC().Format(time.RFC3339Nano)
	}
	return info
}

func cloneStringMap(input map[string]string) map[string]string {
	if len(input) == 0 {
		return nil
	}
	result := make(map[string]string, len(input))
	for key, value := range input {
		result[key] = value
	}
	return result
}

func r2SDKError(operation string, err error) error {
	if err == nil {
		return nil
	}
	var apiError smithy.APIError
	if errors.As(err, &apiError) {
		message := strings.TrimSpace(apiError.ErrorMessage())
		if message == "" {
			message = "R2 returned an error."
		}
		requestID := r2RequestID(err)
		if requestID != "" {
			return plainExitf(3, "R2 S3 %s failed: %s: %s (request id: %s)", operation, apiError.ErrorCode(), message, requestID)
		}
		return plainExitf(3, "R2 S3 %s failed: %s: %s", operation, apiError.ErrorCode(), message)
	}
	var responseError *smithyhttp.ResponseError
	if errors.As(err, &responseError) {
		return plainExitf(3, "R2 S3 %s failed: HTTP %d", operation, responseError.HTTPStatusCode())
	}
	return plainExitf(3, "R2 S3 %s failed: %v", operation, err)
}

func r2RequestID(err error) string {
	var requestID interface{ ServiceRequestID() string }
	if errors.As(err, &requestID) {
		return requestID.ServiceRequestID()
	}
	return ""
}

func sortedR2Headers(headers http.Header) []string {
	keys := make([]string, 0, len(headers))
	for key := range headers {
		if !strings.EqualFold(key, "host") {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}
