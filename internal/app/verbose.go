package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

var verboseOption = helpOption{
	Forms:       []string{"-v", "--verbose"},
	Description: "Show the command, HTTP status and elapsed time on stderr. Use before or after the command.",
}

func isVerbose(arg string) bool { return arg == "-v" || arg == "--verbose" }

func splitVerbose(args []string) ([]string, bool) {
	enabled := false
	for len(args) > 0 && isVerbose(args[0]) {
		enabled = true
		args = args[1:]
	}
	// Leading help and shell completion requests take flags as literal data.
	if len(args) == 0 || isHelp(args[0]) || args[0] == "--help=full" || args[0] == "__complete" || !slices.ContainsFunc(args, isVerbose) {
		return args, enabled
	}
	var filtered []string
	start := 0
	scanCommandArgs(args, func(i int) {
		enabled = true
		filtered = append(filtered, args[start:i]...)
		start = i + 1
	})
	if start == 0 {
		return args, enabled
	}
	return append(filtered, args[start:]...), enabled
}

type verboseLog struct {
	out      io.Writer
	mu       sync.Mutex
	requests int
}

// Never log arbitrary arguments, request targets, headers, bodies or errors.
// Object keys, simulated cookies and DNS content can all be sensitive.
func (v *verboseLog) record(service, method string, status int, start time.Time) {
	switch method {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
	default:
		method = "HTTP"
	}
	result := "transport error"
	if status > 0 {
		result = fmt.Sprintf("%d %s", status, http.StatusText(status))
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.requests++
	fmt.Fprintf(v.out, "cf: %s %s  %s  %s\n", method, service, result, time.Since(start).Round(time.Microsecond))
}

func (v *verboseLog) finish(start time.Time, code int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	fmt.Fprintf(v.out, "cf: exit %d  HTTP requests %d  elapsed %s\n", code, v.requests, time.Since(start).Round(time.Microsecond))
}

type verboseTransport struct {
	next transport
	log  *verboseLog
}

// Use only bundled route templates, never values from the request URL or
// a user-supplied completion catalog. Keep the normal startup path lazy.
var verboseRoutes = sync.OnceValue(func() map[string][]string {
	routes := make(map[string][]string)
	data, err := embeddedAssets.ReadFile("assets/completions/cf-api.tsv")
	if err == nil {
		entries, _ := readCatalog(data)
		for _, entry := range entries {
			routes[entry.Method] = append(routes[entry.Method], entry.Path)
		}
	}
	return routes
})

func verboseTarget(input request) string {
	if !strings.HasPrefix(input.URL, cloudflareAPIBase+"/") && input.URL != cloudflareAPIBase {
		return "website"
	}
	path := normalizeCompletionPath(input.URL)
	// The catalog has one generic route for most zone settings. Distinguish
	// individual reads during a snapshot or audit using the local inventory.
	if templatePathMatches("/zones/{zone_id}/settings/{id}", path) {
		if key := splitAPIPath(path)[3]; slices.Contains(settingsCatalog, key) {
			return "/zones/{zone_id}/settings/" + key
		}
	}
	for _, route := range verboseRoutes()[input.Method] {
		if templatePathMatches(route, path) {
			return route
		}
	}
	return "Cloudflare API"
}

func (t verboseTransport) Do(ctx context.Context, input request) (response, error) {
	target := verboseTarget(input)
	start := time.Now()
	result, err := t.next.Do(ctx, input)
	t.log.record(target, input.Method, result.Status, start)
	return result, err
}

type verboseR2Client struct {
	next interface {
		Do(*http.Request) (*http.Response, error)
	}
	log *verboseLog
}

func (c verboseR2Client) Do(req *http.Request) (*http.Response, error) {
	start := time.Now()
	resp, err := c.next.Do(req)
	var status int
	if resp != nil {
		status = resp.StatusCode
	}
	c.log.record("R2", req.Method, status, start)
	return resp, err
}
