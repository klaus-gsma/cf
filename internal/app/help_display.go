package app

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// A help page is plain text unless the destination is a terminal. Measure
// unstyled text so ANSI escapes never affect alignment or line wrapping.
type helpPage struct {
	strings.Builder
	name  string
	width int
	color bool
}

func newHelpPage(out io.Writer, name string) *helpPage {
	p := &helpPage{name: name, width: 80}
	if terminal, ok := out.(*os.File); ok && isTerminal(terminal) {
		_, noColor := os.LookupEnv("NO_COLOR")
		p.color = !noColor && os.Getenv("TERM") != "dumb"
		width, _ := strconv.Atoi(os.Getenv("COLUMNS"))
		if width <= 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			defer cancel()
			_, width = terminalDimensions(ctx, terminal)
		}
		p.width = min(110, max(36, width))
	}
	return p
}

func (p *helpPage) style(code, s string) string {
	if !p.color {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func (p *helpPage) section(title string) {
	fmt.Fprintln(p, "\n"+p.style("1;36", title))
}

func (p *helpPage) command(text string) string {
	return renderHelpCommand(text, p.name)
}

func (p *helpPage) line(indent int, text string) {
	p.wrap(strings.Repeat(" ", indent), indent, indent, text)
}

// Preserve the words in flags, URLs and examples even on narrow terminals.
func (p *helpPage) wrap(prefix string, prefixWidth, indent int, text string) {
	p.WriteString(prefix)
	column := prefixWidth
	for i, word := range strings.Fields(text) {
		n := utf8.RuneCountInString(word)
		if i > 0 {
			if column+1+n > p.width {
				p.WriteString("\n" + strings.Repeat(" ", indent))
				column = indent
			} else {
				p.WriteByte(' ')
				column++
			}
		}
		p.WriteString(word)
		column += n
	}
	p.WriteByte('\n')
}

type helpRow struct{ label, description string }

func (p *helpPage) rows(rows []helpRow) {
	p.columns(rows, 0)
}

func (p *helpPage) columns(rows []helpRow, width int) {
	// A single long option should not squeeze every description on the page.
	for _, r := range rows {
		if n := utf8.RuneCountInString(r.label); n <= min(p.width/2, 34) {
			width = max(width, n)
		}
	}
	for _, r := range rows {
		label := "  " + p.style("1", r.label)
		n := utf8.RuneCountInString(r.label)
		if n > width || p.width-width-4 < 23 {
			fmt.Fprintln(p, label)
			p.line(4, r.description)
		} else {
			p.wrap(label+strings.Repeat(" ", width-n+2), width+4, width+4, r.description)
		}
	}
}

func (p *helpPage) title(path, summary string) {
	name := p.name + " " + path
	if utf8.RuneCountInString(name+" — "+summary) <= p.width {
		fmt.Fprintln(p, p.style("1", name)+" — "+summary)
	} else {
		fmt.Fprintln(p, p.style("1", name))
		p.line(0, summary)
	}
}

// Short task descriptions keep the home page within 24 lines at 80 columns.
// All other views, including the complete index, use the topic summaries.
type helpGroup struct {
	title string
	items []helpRow
}

var helpSections = []helpGroup{
	{"Sites and traffic", []helpRow{
		{"dns", "Records, SPF and CAA"},
		{"redirect", "Pages, hosts, wildcards"},
		{"rule", "Simulate requests"},
		{"zone", "Status, setup and plans"},
		{"settings", "Set, audit and compare"},
		{"doctor", "Domain health checks"},
	}},
	{"Security and access", []helpRow{
		{"tls", "SSL settings and certs"},
		{"mail", "MX, SPF, DKIM and DMARC"},
		{"access", "Protect applications"},
		{"waf", "Managed firewall rules"},
		{"user", "Members and permissions"},
		{"token", "Account API tokens"},
	}},
	{"Storage, backups and APIs", []helpRow{
		{"snapshot", "Save and compare zones"},
		{"cache", "Purge, rules, WordPress"},
		{"list", "Rules Lists and items"},
		{"kv", "Workers KV namespaces"},
		{"r2", "Buckets and objects"},
		{"aig", "AI Gateways and credits"},
		{"api", "Direct REST requests"},
	}},
	{"Account and tools", []helpRow{
		{"account", "Details and usage"},
		{"auth", "Verify API credentials"},
		{"use", "Select a default account"},
		{"profile", "Edit your profile"},
		{"open", "Open the dashboard"},
		{"completion", "Bash, Zsh and Fish"},
		{"version", "Build and installation"},
	}},
}

func (p *helpPage) pair(left, right helpGroup) {
	column := p.width / 2
	fmt.Fprintf(p, "\n%s%s%s\n", p.style("1;36", left.title), strings.Repeat(" ", column-len(left.title)), p.style("1;36", right.title))
	for i := 0; i < max(len(left.items), len(right.items)); i++ {
		used := 0
		if i < len(left.items) {
			item := left.items[i]
			fmt.Fprintf(p, "  %s  %s", p.style("1", fmt.Sprintf("%-10s", item.label)), item.description)
			used = 14 + utf8.RuneCountInString(item.description)
		}
		if i < len(right.items) {
			item := right.items[i]
			fmt.Fprintf(p, "%s  %s  %s", strings.Repeat(" ", max(2, column-used)), p.style("1", fmt.Sprintf("%-10s", item.label)), item.description)
		}
		p.WriteByte('\n')
	}
}

func (p *helpPage) home(all bool) {
	fmt.Fprintln(p, p.style("1", p.name)+"  ·  Cloudflare CLI")
	p.line(0, "Usage: "+p.name+" [-v|--verbose] <command> [arguments] [options]")
	if all {
		for _, root := range helpChildren("") {
			p.section(p.name + " " + root)
			p.line(2, p.command(commandHelpTopics[root].Summary))
			p.commands(helpDescendants(root))
		}
	} else {
		for i := 0; i < len(helpSections); i++ {
			group := helpSections[i]
			if p.width >= 80 && i+1 < len(helpSections) {
				i++
				p.pair(group, helpSections[i])
			} else {
				p.section(group.title)
				p.columns(group.items, 10)
			}
		}
	}
	p.WriteByte('\n')
	p.rows([]helpRow{
		{p.name + " help search \"delete mx\"", "Find commands by task or flag"},
		{p.name + " dns --help", "Browse a group or try " + p.name + " dns add --help"},
		{p.name + " help config", "Credentials and environment variables"},
		{p.name + " help --all", "List every command"},
	})
}

func (p *helpPage) search(query string) error {
	if isVerbose(query) {
		p.option("", verboseOption)
		return nil
	}
	if isHelp(query) {
		p.title("help search", "Find commands by task, keyword or exact option.")
		p.examples([]string{"cf help search delete mx", "cf help search --priority"})
		return nil
	}
	if strings.TrimSpace(query) == "" {
		return failf("Usage: %s help search <task or flag>\nTry %s help search \"delete mx\".", p.name, p.name)
	}
	paths := searchHelp(query)
	if len(paths) == 0 {
		return failf("No matching commands. Try fewer words or browse %s help --all.", p.name)
	}
	if len(paths) == 1 {
		terms := helpSearchTerms(query)
		for _, option := range commandHelpTopics[paths[0]].Options {
			for _, form := range option.Forms {
				if terms[form] {
					p.option(paths[0], option)
					return nil
				}
			}
		}
	}
	fmt.Fprintln(p, p.style("1;36", "Matching commands"))
	p.commands(paths)
	p.WriteByte('\n')
	p.rows([]helpRow{{"Try", p.examplePath(paths[0]) + " --help"}})
	return nil
}

// Flag help retains the full description, even if the short guide uses Brief.
func (p *helpPage) option(path string, option helpOption) {
	if path == "" {
		fmt.Fprintln(p, p.style("1", option.label())+" — Global option")
		p.line(2, option.Description)
		p.examples([]string{"cf -v dns get example.com", "cf version --verbose"})
		return
	}
	p.title(path, option.label())
	p.WriteByte('\n')
	p.line(2, p.command(option.Description))
examples:
	for _, example := range commandHelpTopics[path].Examples {
		for _, word := range strings.Fields(example) {
			flag, _, _ := strings.Cut(word, "=")
			if slices.Contains(option.Forms, flag) {
				p.examples([]string{example})
				break examples
			}
		}
	}
	p.WriteByte('\n')
	p.rows([]helpRow{{"All options", p.examplePath(path) + " --help"}})
}

// Never put shell redirection in a command the user is invited to paste.
func (p *helpPage) examplePath(path string) string {
	return p.name + " " + strings.ReplaceAll(path, "<zone>", "example.com")
}

func (p *helpPage) commands(paths []string) {
	var rows []helpRow
	for _, path := range paths {
		topic := commandHelpTopics[path]
		rows = append(rows, helpRow{p.name + " " + path, p.command(topic.Summary)})
	}
	p.rows(rows)
}

func (p *helpPage) examples(examples []string) {
	if len(examples) == 0 {
		return
	}
	p.section("Examples")
	for _, e := range examples {
		// Keep commands copyable, including spaces and quoting in values.
		fmt.Fprintln(p, "  "+p.command(e))
	}
}

func (p *helpPage) topic(path string) {
	topic := commandHelpTopics[path]
	p.title(path, p.command(topic.Summary))
	children := helpChildren(path)
	// A shared syntax such as "dns spf <add|remove> <fqdn> <term>" conveys
	// required arguments that a list of action names alone would hide.
	if len(children) == 0 || (len(topic.Usage) == 1 && !strings.Contains(topic.Usage[0], "<command>")) {
		p.section("Usage")
		for _, usage := range topic.Usage[:min(2, len(topic.Usage))] {
			if required, _, ok := strings.Cut(usage, " [--"); ok && len(usage) > p.width-2 {
				usage = required + " [options]"
			}
			p.line(2, p.command(usage))
		}
	}
	if len(children) != 0 {
		// A group with only a positional selector or another group would
		// otherwise hide its actual commands (zone and waf).
		for len(children) == 1 && len(helpChildren(children[0])) > 0 {
			children = helpChildren(children[0])
		}
		if path == "zone" || path == "zone <zone>" {
			if path == "zone" {
				// Include the original plan commands alongside zone list/info.
				children = slices.DeleteFunc(children, func(child string) bool { return child == "zone <zone>" })
				children = append(children, helpChildren("zone <zone>")...)
			}
			// Both get and set require the additional rate (or plan) keyword.
			for i, child := range children {
				if actions := helpChildren(child); len(actions) == 1 {
					children[i] = actions[0]
				}
			}
		}
		switch path {
		case "aig":
			var gateways, billing []string
			for _, child := range children {
				if child == "aig billing" || isAIGBillingAction(strings.TrimPrefix(child, "aig ")) {
					billing = append(billing, child)
				} else {
					gateways = append(gateways, child)
				}
			}
			p.section("Gateways")
			p.commands(gateways)
			p.section("Credits and billing")
			p.commands(billing)
		default:
			p.section("Commands")
			p.commands(children)
		}
	}
	if len(topic.Aliases) > 0 {
		p.line(2, "Aliases: "+strings.Join(topic.Aliases, ", "))
	}
	if len(topic.Notes) > 0 {
		p.WriteByte('\n')
		for _, note := range topic.Notes {
			p.line(2, p.command(note))
		}
	}
	// Keep the command list and the links on one screen for large groups.
	// The expanded guide always includes every example.
	count := min(3, len(topic.Examples))
	if len(children) > 0 {
		const rowsForHeadingAndLinks = 5
		count = min(count, max(0, 24-rowsForHeadingAndLinks-strings.Count(p.String(), "\n")))
	}
	p.examples(topic.Examples[:count])
	if len(topic.Options) > 0 {
		p.section("Options")
		var rows []helpRow
		for _, option := range topic.Options {
			desc := option.Brief
			if desc == "" {
				desc = option.Description
			}
			rows = append(rows, helpRow{option.label(), p.command(desc)})
		}
		p.rows(rows)
	}
	p.WriteByte('\n')
	var links []helpRow
	if len(children) > 0 {
		example := children[0]
		for _, child := range children {
			if strings.HasSuffix(child, " get") || strings.HasSuffix(child, " list") {
				example = child
				break
			}
		}
		links = append(links, helpRow{"Try", p.examplePath(example) + " --help"})
	}
	links = append(links, helpRow{"Full guide", p.name + " help --all " + strings.ReplaceAll(path, "<zone>", "example.com")})
	p.rows(links)
}

func (o helpOption) label() string {
	label := strings.Join(o.Forms, ", ")
	if o.Value != "" {
		if o.OptionalValue {
			return label + " [" + o.Value + "]"
		}
		label += " " + o.Value
	}
	return label
}

func (p *helpPage) render(path string, full bool) {
	switch {
	case path == "":
		p.home(full)
	case full:
		p.WriteString(renderFullHelp(path, p.name))
	default:
		p.topic(path)
	}
}

func helpText(out io.Writer, path string) string {
	p := newHelpPage(out, helpCommandName)
	p.render(path, false)
	return p.String()
}
