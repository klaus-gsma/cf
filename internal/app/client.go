package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	cloudflareAPIBase   = "https://api.cloudflare.com/client/v4"
	maxAPIRetries       = 20
	initialAPIRetryWait = time.Second
	// Cloudflare's global REST API rate-limit window is five minutes. Waiting
	// longer on one response cannot improve recovery from that global window.
	maxAPIRetryWait = 5 * time.Minute
)

type Client struct {
	base        string
	auth        authConfig
	transport   transport
	debug       func(string, ...any)
	sleep       func(time.Duration)
	retryWriter io.Writer
}

func (c *Client) withAuth(headers []header) []header {
	result := make([]header, 0, len(c.auth.headers)+len(headers))
	result = append(result, c.auth.headers...)
	result = append(result, headers...)
	return result
}

func (c *Client) do(ctx context.Context, input request, retries int) (response, error) {
	if retries > maxAPIRetries {
		retries = maxAPIRetries
	}
	delay := initialAPIRetryWait
	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			if err := ctx.Err(); err != nil {
				return response{}, err
			}
		}
		result, err := c.transport.Do(ctx, input)
		if err != nil {
			if attempt >= retries {
				return response{}, err
			}
			c.debug("retry transport method=%s url=%s attempt=%d/%d", input.Method, diagnosticURL(input.URL), attempt+1, retries)
			writer := c.retryWriter
			if writer == nil {
				writer = io.Discard
			}
			fmt.Fprintf(writer, "API retry %d/%d after transport failure (sleep %s)\n", attempt+1, retries, durationSeconds(delay))
			if err := c.waitForRetry(ctx, delay); err != nil {
				return response{}, err
			}
			delay = nextAPIRetryWait(delay)
			continue
		}
		responseBytes := result.BodySize
		if responseBytes == 0 {
			responseBytes = int64(len(result.Body))
		}
		c.debug("%s %s status=%d response_bytes=%d", input.Method, diagnosticURL(input.URL), result.Status, responseBytes)
		if (result.Status == http.StatusTooManyRequests || result.Status >= 500) && attempt < retries {
			wait := delay
			if raw := result.Headers.Get("Retry-After"); raw != "" {
				wait = retryAfterWait(raw, wait)
			}
			writer := c.retryWriter
			if writer == nil {
				writer = io.Discard
			}
			fmt.Fprintf(writer, "API retry %d/%d after HTTP %d (sleep %s)\n", attempt+1, retries, result.Status, durationSeconds(wait))
			if err := c.waitForRetry(ctx, wait); err != nil {
				return response{}, err
			}
			delay = nextAPIRetryWait(delay)
			continue
		}
		return result, nil
	}
}

func (c *Client) waitForRetry(ctx context.Context, delay time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.sleep != nil {
		// Tests inject a no-op here to exercise retry sequences without waiting.
		c.sleep(delay)
		return ctx.Err()
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		// Check again at the reattempt boundary in case cancellation raced with
		// the timer firing.
		return ctx.Err()
	}
}

func retryAfterWait(raw string, fallback time.Duration) time.Duration {
	seconds, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return fallback
	}
	maxSeconds := uint64(maxAPIRetryWait / time.Second)
	if seconds >= maxSeconds {
		return maxAPIRetryWait
	}
	// Clamp in seconds before converting so an attacker-controlled header
	// cannot overflow time.Duration during multiplication.
	return time.Duration(seconds) * time.Second
}

func nextAPIRetryWait(current time.Duration) time.Duration {
	if current >= maxAPIRetryWait/2 {
		return maxAPIRetryWait
	}
	return current * 2
}

func durationSeconds(value time.Duration) string {
	return strconv.FormatInt(int64(value/time.Second), 10) + "s"
}

func (c *Client) request(ctx context.Context, method, url string, body []byte, headers []header, forms []string, retries int) (response, error) {
	return c.requestInput(ctx, request{Method: method, URL: url, Headers: headers, Body: body, Forms: forms}, retries)
}

func (c *Client) requestInput(ctx context.Context, input request, retries int) (response, error) {
	input.Headers = c.withAuth(input.Headers)
	result, err := c.do(ctx, input, retries)
	if err != nil {
		return response{}, failf("Cloudflare API transport failed: %s %s: %s", input.Method, diagnosticURL(input.URL), diagnosticTransportDetail(err, input.URL, input.Headers))
	}
	return result, nil
}

func (c *Client) requestJSON(ctx context.Context, method, url string, body any) (map[string]any, error) {
	return c.requestJSONRetries(ctx, method, url, body, 0)
}

func (c *Client) requestJSONRetries(ctx context.Context, method, url string, body any, retries int) (map[string]any, error) {
	var data []byte
	if body != nil {
		data = compactJSON(body)
	}
	result, err := c.request(ctx, method, url, data, []header{{Name: "Content-Type", Value: "application/json"}}, nil, retries)
	if err != nil {
		return nil, err
	}
	if result.Status < 200 || result.Status >= 300 {
		return nil, cloudflareResponseError(result.Status, method, url, result.Body, false, c.auth.headers)
	}
	envelope, err := decodeEnvelope(result.Body)
	if err != nil {
		return nil, diagnosticRequestError(err, url, c.auth.headers)
	}
	return envelope, nil
}

func (c *Client) getJSONOr404(ctx context.Context, url string) (map[string]any, bool, error) {
	result, err := c.request(ctx, http.MethodGet, url, nil, []header{{Name: "Content-Type", Value: "application/json"}}, nil, 0)
	if err != nil {
		return nil, false, err
	}
	if result.Status == http.StatusNotFound {
		return nil, true, nil
	}
	if result.Status < 200 || result.Status >= 300 {
		return nil, false, cloudflareResponseError(result.Status, http.MethodGet, url, result.Body, false, c.auth.headers)
	}
	envelope, err := decodeEnvelope(result.Body)
	if err != nil {
		return nil, false, diagnosticRequestError(err, url, c.auth.headers)
	}
	return envelope, false, nil
}

func decodeEnvelope(data []byte) (map[string]any, error) {
	var envelope map[string]any
	if err := decodeJSON(data, &envelope); err != nil {
		return nil, plainExitf(3, "Cloudflare API returned an invalid JSON response.")
	}
	if success, ok := envelope["success"].(bool); !ok || !success {
		return nil, cloudflareEnvelopeError(data)
	}
	return envelope, nil
}

func cloudflareResponseError(status int, method, url string, data []byte, logical bool, sensitiveHeaderGroups ...[]header) error {
	diagnosticEndpoint := diagnosticURL(url)
	label := fmt.Sprintf("Cloudflare API request failed: HTTP %d (%s %s)", status, method, diagnosticEndpoint)
	if logical {
		label = fmt.Sprintf("Cloudflare API request failed despite HTTP %d (%s %s)", status, method, diagnosticEndpoint)
	}
	details := cloudflareErrorDetails(data)
	if details != "" {
		label += "\n" + diagnosticSensitiveText(details, url, sensitiveHeaderGroups...)
	}
	return plainExitf(3, "%s", label)
}

func cloudflareEnvelopeError(data []byte) error {
	details := cloudflareErrorDetails(data)
	if details == "" {
		details = "Cloudflare API response did not indicate success."
	}
	return plainExitf(3, "%s", details)
}

func cloudflareErrorDetails(data []byte) string {
	value, err := decodeAny(data)
	if err != nil {
		return string(data)
	}
	root, ok := value.(map[string]any)
	if !ok {
		return jsonString(value)
	}
	var lines []string
	if rawErrors, ok := root["errors"].([]any); ok {
		for _, raw := range rawErrors {
			if item, ok := raw.(map[string]any); ok {
				message := stringValue(item["message"])
				if message == "" {
					message = stringValue(item["detail"])
				}
				if message == "" {
					message = jsonString(item)
				}
				if code := stringValue(item["code"]); code != "" {
					lines = append(lines, "- ["+code+"] "+message)
				} else {
					lines = append(lines, "- "+message)
				}
			} else {
				lines = append(lines, "- "+stringValue(raw))
			}
		}
	}
	if len(lines) == 0 {
		for _, key := range []string{"detail", "message", "title"} {
			if text := stringValue(root[key]); text != "" {
				return text
			}
		}
	}
	return strings.Join(lines, "\n")
}

func envelopeResult(envelope map[string]any) any { return envelope["result"] }

func envelopeResultMap(envelope map[string]any) (map[string]any, error) {
	result, ok := envelopeResult(envelope).(map[string]any)
	if !ok {
		return nil, failf("Cloudflare API returned an unexpected result.")
	}
	return result, nil
}

func envelopeResultArray(envelope map[string]any) ([]any, error) {
	result, ok := envelopeResult(envelope).([]any)
	if !ok {
		return nil, failf("Cloudflare API returned an unexpected result.")
	}
	return result, nil
}

func parseJSONNumber(value any) (float64, bool) {
	switch value := value.(type) {
	case json.Number:
		number, err := value.Float64()
		return number, err == nil
	case float64:
		return value, true
	case float32:
		return float64(value), true
	case int:
		return float64(value), true
	case int64:
		return float64(value), true
	case uint:
		return float64(value), true
	case uint32:
		return float64(value), true
	case uint64:
		return float64(value), true
	default:
		return 0, false
	}
}
