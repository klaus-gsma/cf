package app

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"
)

type App struct {
	ctx              context.Context
	in               io.Reader
	out              io.Writer
	err              io.Writer
	env              *Environment
	client           *Client
	dnsActor         *dnsAttributionIdentity
	dnsActorErr      error
	dnsCommentLimits map[string]int
	r2Factory        r2StoreFactory
	openURL          func(string) error
	openPromptInput  func() (io.ReadCloser, error)
	auth             authConfig
	terminal         bool
	inputTerminal    bool
	now              func() time.Time
	sleep            func(time.Duration)
}

func Run(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) int {
	// Help is entirely local, even when configuration is missing or invalid.
	if handled, code := (&App{out: out}).handleHelp(args); handled {
		return code
	}
	env, err := loadEnvironment()
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	a := &App{
		ctx: ctx, in: in, out: out, err: stderr, env: env,
		terminal: isTerminal(out), inputTerminal: isInputTerminal(in), now: time.Now, sleep: time.Sleep,
		r2Factory: newR2SDKStore, openURL: openDefaultBrowser, openPromptInput: openControllingTerminal,
	}
	if len(args) == 0 {
		io.WriteString(out, usageText)
		return 1
	}

	// R2's S3-compatible API uses separate SigV4 access credentials. Do not
	// require or attach Cloudflare REST API authentication for that command.
	required := !allowsOptionalAuth(args) && !isScopedUsageOnlyCommand(args) && args[0] != "r2" && !tokenFileVerificationRequested(args)
	auth, authErr := configureAuth(env, required)
	if authErr != nil {
		return a.report(authErr)
	}
	a.auth = auth
	a.client = &Client{
		base: cloudflareAPIBase, auth: auth, transport: newTransport(env),
		debug: a.debugf, retryWriter: stderr,
	}

	return a.report(a.dispatch(args))
}

func (a *App) report(err error) int {
	if err == nil {
		return 0
	}
	if controlled, ok := err.(*exitError); ok {
		if controlled.message != "" {
			if controlled.prefix {
				fmt.Fprintf(a.err, "Error: %s\n", controlled.message)
			} else {
				fmt.Fprintln(a.err, controlled.message)
			}
		}
		if controlled.code == 0 {
			return 1
		}
		return controlled.code
	}
	fmt.Fprintf(a.err, "Error: %v\n", err)
	return 1
}

func (a *App) debugf(format string, args ...any) {
	switch a.env.Get("CF_DEBUG") {
	case "1", "true", "TRUE", "yes", "YES":
		fmt.Fprintf(a.err, "debug: "+format+"\n", args...)
	}
}

func allowsOptionalAuth(args []string) bool {
	// These commands need credentials only if they have to look up an account.
	if len(args) > 0 && args[0] == "use" {
		return true
	}
	if len(args) > 1 && args[0] == "aig" {
		return args[1] == "topup" || (args[1] == "billing" && len(args) > 2 && args[2] == "topup")
	}
	if len(args) > 0 && (args[0] == "completion" || args[0] == "completions" || args[0] == "__complete") {
		return true
	}
	if len(args) < 3 || (args[0] != "settings" && args[0] != "setting") || args[1] != "baseline" {
		return false
	}
	return args[2] == "validate" || args[2] == "show"
}

func isScopedUsageOnlyCommand(args []string) bool {
	if len(args) == 1 {
		switch args[0] {
		case "dns", "kv", "cache", "aig", "waf", "zone", "user", "token", "redirect", "access":
			return true
		}
	}
	if len(args) == 2 {
		return (args[0] == "dns" && (args[1] == "caa" || args[1] == "spf")) ||
			(args[0] == "user" && args[1] == "permissions") ||
			(args[0] == "token" && args[1] == "permissions") ||
			(args[0] == "cache" && (args[1] == "rules" || args[1] == "rule")) ||
			(args[0] == "waf" && args[1] == "managed")
	}
	return false
}

func isHelp(value string) bool {
	return value == "help" || value == "-h" || value == "--help"
}

func (a *App) dispatch(args []string) error {
	command := args[0]
	rest := args[1:]
	switch command {
	case "auth":
		return a.runAuth(rest)
	case "api", "request":
		return a.runAPI(rest)
	case "use":
		return a.runUse(rest)
	case "profile":
		return a.runProfile(rest)
	case "open":
		return a.runOpen(rest)
	case "dns":
		return a.runDNS(rest)
	case "access":
		return a.runAccess(rest)
	case "cache":
		return a.runCache(rest)
	case "redirect":
		return a.runRedirect(rest)
	case "kv":
		return a.runKV(rest)
	case "r2":
		return a.runR2(rest)
	case "aig":
		return a.runAIG(rest)
	case "waf":
		return a.runWAF(rest)
	case "zone":
		return a.runZone(rest)
	case "user":
		return a.runUser(rest)
	case "token":
		return a.runToken(rest)
	case "list", "lists":
		return a.runLists(rest)
	case "settings", "setting":
		return a.runSettings(rest)
	case "completion", "completions":
		return a.runCompletion(rest)
	case "__complete":
		return a.runHiddenCompletion(rest)
	default:
		io.WriteString(a.err, usageText)
		return silentExit(1)
	}
}

func lower(value string) string { return strings.ToLower(value) }

func (a *App) println(format string, args ...any) {
	fmt.Fprintf(a.out, format+"\n", args...)
}
