package app

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
)

// commandHelp is shared by the command index, concise help, search and manual.
// Notes are essential context (especially scope and safety) shown in both views.
type commandHelp struct {
	Summary  string
	Keywords string // Search terms a user might know instead of the command name.
	Usage    []string
	Notes    []string
	Details  string
	Options  []helpOption
	Aliases  []string
	Examples []string
}

type helpOption struct {
	Forms         []string
	Value         string
	Description   string
	Brief         string // Optional short description for the command overview.
	OptionalValue bool
}

var commandHelpTopics = buildCommandHelp()

func buildCommandHelp() map[string]commandHelp {
	topics := make(map[string]commandHelp)
	for _, family := range []map[string]commandHelp{
		coreCommandHelp(), dnsCommandHelp(), cacheKVCommandHelp(),
		redirectDiagnosticsHelp(), redirectPortabilityHelp(), ruleCommandHelp(), snapshotCommandHelp(),
		dnsInventoryHelp(), dnsPortabilityHelp(), dnsCheckHelp(),
		accountAdminHelp(), zoneAdminHelp(), mailCheckHelp(), mailSetupHelp(), tlsCommandHelp(), doctorHelp(),
		listsSettingsCommandHelp(), aigR2CommandHelp(), wafZoneCommandHelp(), userCommandHelp(), tokenCommandHelp(), accessCommandHelp(),
	} {
		for path, topic := range family {
			if _, exists := topics[path]; exists {
				panic("duplicate help command: " + path)
			}
			topics[path] = topic
		}
	}
	return topics
}

// Keep help resolution ahead of configuration, account discovery and stdin.
func (a *App) handleHelp(args []string) (bool, int) {
	if len(args) == 0 || args[0] == "__complete" {
		return false, 0
	}
	if isHelp(args[0]) || args[0] == "--help=full" {
		p := newHelpPage(a.out, helpCommandName)
		if err := p.browse(args[1:], args[0] == "--help=full"); err != nil {
			return true, a.report(err)
		}
		io.WriteString(a.out, p.String())
		return true, 0
	}
	path, flag, unmatched := scanCommandHelp(args)
	if path == "" {
		return true, a.report(unknownHelp("command", "", args[0]))
	}
	if flag == "" {
		return false, 0
	}
	// A leaf accepts resource names and values, which must never appear in
	// typo diagnostics. Only suggest a correction to a command in a group.
	if unmatched != "" && path != "kv namespaces" && suggestHelp(path, unmatched) != "" {
		return true, a.report(unknownHelp("command", path, unmatched))
	}
	p := newHelpPage(a.out, helpCommandName)
	p.render(path, flag == "--help=full")
	io.WriteString(a.out, p.String())
	return true, 0
}

// A leading help request only accepts a command path or a local help topic.
// Never forward the remaining words to the command being described.
func (p *helpPage) browse(args []string, full bool) error {
	if len(args) > 0 && (args[0] == "search" || args[0] == "--search") {
		return p.search(strings.Join(args[1:], " "))
	}
	path := ""
	for i, word := range args {
		// A trailing flag belongs to the selected command. In particular,
		// "help dns caa delete --all" explains what will be deleted, while
		// "help --all dns caa delete" opens the full guide.
		if i == len(args)-1 && strings.HasPrefix(word, "-") {
			for _, option := range commandHelpTopics[path].Options {
				if slices.Contains(option.Forms, word) {
					p.option(path, option)
					return nil
				}
			}
			if isVerbose(word) {
				p.option(path, verboseOption)
				return nil
			}
		}
		if word == "--all" || word == "--help=full" {
			full = true
			continue
		}
		if isHelp(word) {
			break
		}
		if path == "" && word == "config" {
			if i+1 < len(args) && !isHelp(args[i+1]) {
				return unknownHelp("help topic", "", args[i+1])
			}
			p.WriteString(p.command(configHelpText))
			return nil
		}
		child, found := helpChild(path, word)
		if !found {
			return unknownHelp("help topic", path, word)
		}
		path = child
	}
	p.render(path, full)
	return nil
}

func unknownHelp(kind, parent, word string) error {
	word, _, _ = strings.Cut(word, "=")
	hint := strings.TrimSpace(helpCommandName + " " + strings.ReplaceAll(parent, "<zone>", "example.com"))
	near := ""
	if path := suggestHelp(parent, word); path != "" {
		near = fmt.Sprintf(" Did you mean %s %s?", helpCommandName, strings.ReplaceAll(path, "<zone>", "example.com"))
	}
	return failf("Unknown %s %q.%s Try %s --help.", kind, word, near, hint)
}

// scanCommandHelp follows the command tree while skipping options and their
// values. Values such as --comment '--help' must never turn a write into help.
// A positional placeholder supports `zone <zone> get rate` without mistaking
// arbitrary resource names or data for subcommands elsewhere.
func scanCommandHelp(args []string) (string, string, string) {
	return scanCommandArgs(args, nil)
}

// Share option arity with global flag handling. In particular a flag-shaped
// option value must never disappear from a request body or record comment.
func scanCommandArgs(args []string, onVerbose func(int)) (string, string, string) {
	if len(args) == 0 {
		return "", "", ""
	}
	path, found := helpChild("", args[0])
	if !found {
		return "", "", ""
	}
	matching := true
	var unmatched string
	for index := 1; index < len(args); index++ {
		argument := args[index]
		if argument == "--" {
			break
		}
		if onVerbose != nil && isVerbose(argument) {
			onVerbose(index)
			continue
		}
		if argument == "--help" || argument == "--help=full" || argument == "-h" || (matching && argument == "help" && len(helpDescendants(path)) > 0) {
			return path, argument, unmatched
		}
		if strings.HasPrefix(argument, "-") {
			name, _, inline := strings.Cut(argument, "=")
			if !inline {
				if option, ok := findHelpOption(path, name); ok && option.Value != "" && index+1 < len(args) {
					if !option.OptionalValue || !strings.HasPrefix(args[index+1], "-") {
						index++
					}
				}
			}
			continue
		}
		if matching {
			if child, ok := helpChild(path, argument); ok {
				path = child
			} else {
				matching = false
				unmatched = argument
			}
		}
	}
	return path, "", ""
}

func helpParent(path string) string {
	if index := strings.LastIndexByte(path, ' '); index >= 0 {
		return path[:index]
	}
	return ""
}

func helpChild(parent, word string) (string, bool) {
	if parent == "r2" || parent == "r2 presign" {
		word = strings.ToLower(word)
	}
	var placeholder string
	for path, topic := range commandHelpTopics {
		if helpParent(path) != parent {
			continue
		}
		name := path
		if parent != "" {
			name = strings.TrimPrefix(path, parent+" ")
		}
		if name == word {
			return path, true
		}
		for _, alias := range topic.Aliases {
			if alias == word {
				return path, true
			}
		}
		if strings.HasPrefix(name, "<") && strings.HasSuffix(name, ">") {
			placeholder = path
		}
	}
	return placeholder, placeholder != ""
}

func findHelpOption(path, name string) (helpOption, bool) {
	for _, option := range commandHelpTopics[path].Options {
		for _, form := range option.Forms {
			if form == name {
				return option, true
			}
		}
	}
	// Some families accept options before their action. Look ahead only inside
	// the selected subtree; never borrow flag arity from an unrelated command.
	for _, child := range helpDescendants(path) {
		for _, option := range commandHelpTopics[child].Options {
			for _, form := range option.Forms {
				if form == name {
					return option, true
				}
			}
		}
	}
	return helpOption{}, false
}

func helpDescendants(path string) []string {
	var paths []string
	for candidate := range commandHelpTopics {
		if strings.HasPrefix(candidate, path+" ") {
			paths = append(paths, candidate)
		}
	}
	sort.Strings(paths)
	return paths
}

func helpChildren(parent string) []string {
	var children []string
	for path := range commandHelpTopics {
		if helpParent(path) == parent {
			children = append(children, path)
		}
	}
	sort.Strings(children)
	return children
}

func renderFullHelp(path, command string) string {
	var output strings.Builder
	paths := append([]string{path}, helpDescendants(path)...)
	for index, current := range paths {
		if index > 0 {
			output.WriteString("\n------------------------------------------------------------\n\n")
		}
		topic := commandHelpTopics[current]
		fmt.Fprintf(&output, "cf %s — %s\n\nUsage:\n", current, topic.Summary)
		if len(topic.Usage) == 0 {
			fmt.Fprintf(&output, "  cf %s <command> [options]\n", current)
		} else {
			for _, usage := range topic.Usage {
				fmt.Fprintf(&output, "  %s\n", usage)
			}
		}
		if len(topic.Aliases) > 0 {
			fmt.Fprintf(&output, "\nAliases: %s\n", strings.Join(topic.Aliases, ", "))
		}
		for _, note := range topic.Notes {
			fmt.Fprintln(&output, note)
		}
		if topic.Details != "" {
			fmt.Fprintf(&output, "\n%s\n", strings.TrimSpace(topic.Details))
		}
		output.WriteString("\nOptions:\n")
		hasVerbose := false
		for _, option := range topic.Options {
			fmt.Fprintf(&output, "  %s\n      %s\n", option.label(), option.Description)
			hasVerbose = hasVerbose || slices.Contains(option.Forms, "--verbose")
		}
		if !hasVerbose {
			fmt.Fprintf(&output, "  %s\n      %s\n", verboseOption.label(), verboseOption.Description)
		}
		output.WriteString("  -h, --help\n      Show a short guide. Use --help=full for the full reference.\n")
		if len(topic.Examples) > 0 {
			output.WriteString("\nExamples:\n")
			for _, example := range topic.Examples {
				fmt.Fprintf(&output, "  %s\n", example)
			}
		}
		children := helpChildren(current)
		if len(children) > 0 {
			output.WriteString("\nSubcommands (full instructions below):\n")
			for _, child := range children {
				fmt.Fprintf(&output, "  cf %s\n      %s\n", child, commandHelpTopics[child].Summary)
			}
		}
	}
	return renderHelpCommand(output.String(), command)
}
