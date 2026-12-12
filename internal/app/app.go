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
	verbose          *verboseLog
	terminal         bool
	inputTerminal    bool
	now              func() time.Time
	sleep            func(time.Duration)
}

func Run(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) (code int) {
	// Help is entirely local, even when configuration is missing or invalid.
	a := &App{
		ctx: ctx, in: in, out: out, err: stderr,
		now: time.Now, sleep: time.Sleep, r2Factory: newR2SDKStore,
		openURL: openDefaultBrowser, openPromptInput: openControllingTerminal,
	}
	args, verbose := splitVerbose(args)
	if len(args) == 0 {
		io.WriteString(out, helpText(out, ""))
		return 1
	}
	if handled, code := a.handleHelp(args); handled {
		return code
	}
	if args[0] == "version" || args[0] == "--version" {
		return a.report(a.runVersion(args[1:], verbose))
	}
	if verbose {
		path, _, _ := scanCommandHelp(args)
		a.verbose = &verboseLog{out: stderr}
		fmt.Fprintf(stderr, "cf: %s\n", path)
		start := time.Now()
		defer func() { a.verbose.finish(start, code) }()
	}
	// The template catalogue is built into the executable, like help.
	if isScopedUsageOnlyCommand(args) || args[0] == "redirect" && isRedirectTemplateCommand(args[1:]) {
		return a.report(a.dispatch(args))
	}
	env, err := loadEnvironment()
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	a.env = env
	a.terminal, a.inputTerminal = isTerminal(out), isInputTerminal(in)

	// R2's S3-compatible API uses separate SigV4 access credentials. Do not
	// require or attach Cloudflare REST API authentication for that command.
	required := !allowsOptionalAuth(args) && args[0] != "r2" && !tokenFileVerificationRequested(args)
	auth, authErr := configureAuth(env, required)
	if authErr != nil {
		return a.report(authErr)
	}
	a.auth = auth
	a.client = &Client{
		base: cloudflareAPIBase, auth: auth, transport: newTransport(env),
		debug: a.debugf, retryWriter: stderr,
	}
	if a.verbose != nil {
		a.client.transport = verboseTransport{a.client.transport, a.verbose}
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

// These invocations return usage or a missing-argument error without needing
// an environment or client. Some bare commands perform reads or consume stdin.
func isScopedUsageOnlyCommand(args []string) bool {
	if len(args) == 1 {
		switch args[0] {
		case "auth", "api", "request", "open", "dns", "kv", "cache", "aig", "waf", "zone", "user", "token",
			"redirect", "access", "r2", "account", "mail", "tls", "doctor", "rule", "snapshot":
			return true
		}
	}
	if len(args) == 2 {
		switch args[0] {
		case "rule", "snapshot":
			return true
		case "redirect":
			return args[1] == "simulate"
		case "api", "request":
			return isPositionalMethod(strings.ToUpper(args[1]))
		case "dns":
			switch args[1] {
			case "caa", "spf", "get", "add", "set", "delete", "del", "rm", "remove", "backup":
				return true
			}
		case "user", "token":
			return args[1] == "permissions"
		case "cache":
			return args[1] == "rules" || args[1] == "rule" || args[1] == "wordpress" || args[1] == "wp"
		case "list", "lists":
			return args[1] == "items" || args[1] == "item"
		case "settings", "setting":
			return args[1] == "baseline"
		case "waf":
			return args[1] == "managed"
		}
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
	case "account":
		return a.runAccountAdmin(rest)
	case "tls":
		return a.runTLS(rest)
	case "doctor":
		return a.runDoctor(rest)
	case "rule":
		return a.runRule(rest)
	case "snapshot":
		return a.runSnapshot(rest)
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
	case "mail":
		if len(rest) > 0 && rest[0] == "setup" {
			return a.runMailSetup(rest[1:])
		}
		return a.runMailCheck(rest)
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
		io.WriteString(a.err, helpText(a.err, ""))
		return silentExit(1)
	}
}

func lower(value string) string { return strings.ToLower(value) }

func (a *App) println(format string, args ...any) {
	fmt.Fprintf(a.out, format+"\n", args...)
}
