package app

import (
	"io"
	"slices"
	"strings"
)

// Endpoints use the same zone-relative spelling as redirect add.
type redirectTemplate struct {
	Name        string `json:"name"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Description string `json:"description"`
}

var redirectTemplates = []redirectTemplate{
	{"apex-to-www", "@", "www", "Apex (@) to www"},
	{"www-to-apex", "www", "@", "www to the apex (@)"},
	{"subdomains-to-apex", "*", "@", "Selected subdomains to the apex (default: all)"},
}

func isRedirectTemplateCommand(args []string) bool {
	return len(args) > 0 && (args[0] == "templates" || args[0] == "template")
}

func lookupRedirectTemplate(value string) (redirectTemplate, error) {
	key := strings.Join(strings.Fields(strings.ToLower(value)), "-")
	key = strings.NewReplacer("@", "apex", "*", "subdomains", "root", "apex").Replace(key)
	for _, t := range redirectTemplates {
		if key == t.Name {
			return t, nil
		}
	}
	return redirectTemplate{}, failf("Unknown redirect template %q. Try %s redirect templates.", value, helpCommandName)
}

// Accept the natural spelling "example.com @ to www" as well as the quoted
// phrase. Never reinterpret a valid hostname such as "to" or "apex-to-www".
func redirectTemplatePhrase(args []string) (string, []string) {
	for i := 0; i < min(2, len(args)); i++ {
		phrase := args[i]
		n := 1
		if i+2 < len(args) && strings.EqualFold(args[i+1], "to") {
			phrase = strings.Join(args[i:i+3], " ")
			n = 3
		}
		switch strings.ToLower(phrase) {
		case "@ to www", "www to @", "* to @":
			return phrase, slices.Delete(args, i, i+n)
		}
	}
	return "", args
}

func (a *App) showRedirectTemplates(args []string) error {
	var json bool
	var selected *redirectTemplate
	for _, arg := range args {
		switch {
		case arg == "--json":
			json = true
		case strings.HasPrefix(arg, "-") || selected != nil:
			return failf("Usage: %s redirect templates [<name>] [--json]", helpCommandName)
		default:
			t, err := lookupRedirectTemplate(arg)
			if err != nil {
				return err
			}
			selected = &t
		}
	}
	if json {
		if selected != nil {
			return writeJSON(a.out, selected, isTerminal(a.out))
		}
		return writeJSON(a.out, redirectTemplates, isTerminal(a.out))
	}

	page := newHelpPage(a.out, helpCommandName)
	var examples []string
	if selected == nil {
		page.title("redirect templates", "Choose a starting point for a redirect.")
		var rows []helpRow
		for _, t := range redirectTemplates {
			rows = append(rows, helpRow{t.Name, t.Description})
		}
		page.WriteByte('\n')
		page.rows(rows)
		examples = []string{
			"cf redirect templates apex-to-www",
			"cf redirect add example.com --template apex-to-www --dry-run",
			"cf redirect add example.com @ to www --dry-run",
		}
	} else {
		page.title("redirect templates "+selected.Name, selected.Description)
		// Expand against a reserved example zone only. Inspecting templates
		// never reads configuration or contacts Cloudflare.
		o := redirectOptions{redirectSpec: redirectSpec{source: selected.Source, destination: selected.Destination, status: 301}}
		if err := o.buildPattern("example.com"); err != nil {
			return err
		}
		page.line(2, o.source+" -> "+o.destination)
		// Demonstrate path and query forwarding using the actual rule.
		host := strings.Replace(o.match.pattern.hosts[0], "*", "blog", 1)
		request := "http://" + host + "/foo?bar=two"
		target := redirectRuleHop(o.match, o.rule()).next(request, 0)
		page.section("Example request")
		page.line(2, request)
		page.line(2, "-> "+target)
		examples = []string{"cf redirect add example.com --template " + selected.Name + " --dry-run"}
		if selected.Name == "subdomains-to-apex" {
			page.WriteByte('\n')
			page.line(2, "Repeat --subdomain for individual hosts or use --subdomains for a list. Omit both to include every subdomain, including www.")
			examples = append(examples,
				"cf redirect add example.com --template subdomains-to-apex --subdomain www --subdomain '*.old' --dry-run",
				"cf redirect add example.com --template subdomains-to-apex --subdomains 'www,*.old' --dry-run")
		}
	}
	page.WriteByte('\n')
	page.line(2, "Defaults to 301 and HTTPS. Keeps the path and query string.")
	page.line(2, "The source must be proxied. --dry-run reads rules without writing.")
	page.examples(examples)
	_, err := io.WriteString(a.out, page.String())
	return err
}
