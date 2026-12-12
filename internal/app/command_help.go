package app

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// commandHelp describes one command, independently of its siblings. Groups are
// rendered with every descendant so their help doubles as a complete reference.
type commandHelp struct {
	Summary  string
	Usage    []string
	Details  string
	Options  []helpOption
	Aliases  []string
	Examples []string
}

type helpOption struct {
	Forms         []string
	Value         string
	Description   string
	OptionalValue bool
}

var commandHelpTopics = buildCommandHelp()

func buildCommandHelp() map[string]commandHelp {
	topics := make(map[string]commandHelp)
	for _, family := range []map[string]commandHelp{
		coreCommandHelp(), dnsCommandHelp(), cacheKVCommandHelp(),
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

func (a *App) handleHelp(args []string) (bool, int) {
	if len(args) == 0 {
		return false, 0
	}
	// Leading help flags keep their global meaning. Only "help" takes a path.
	if args[0] == "help" {
		path := ""
		for _, word := range args[1:] {
			if isHelp(word) {
				break
			}
			child, found := helpChild(path, word)
			if !found {
				parent := strings.TrimSpace(helpCommandName + " " + path)
				topic, _, _ := strings.Cut(word, "=")
				return true, a.report(failf("Unknown help topic %q. Try %s --help.", topic, parent))
			}
			path = child
		}
		if path != "" {
			io.WriteString(a.out, renderCommandHelp(path, helpCommandName))
			return true, 0
		}
	}
	if isHelp(args[0]) {
		io.WriteString(a.out, usageText)
		return true, 0
	}
	path, requested := commandHelpRequest(args)
	if path == "" && args[0] != "__complete" {
		command, _, _ := strings.Cut(args[0], "=")
		return true, a.report(failf("Unknown command %q. Try %s --help.", command, helpCommandName))
	}
	if !requested {
		return false, 0
	}
	io.WriteString(a.out, renderCommandHelp(path, helpCommandName))
	return true, 0
}

// commandHelpRequest follows the command tree while skipping options and their
// values. Values such as --comment '--help' must never turn a write into help.
// A positional placeholder supports `zone <zone> get rate` without mistaking
// arbitrary resource names or data for subcommands elsewhere.
func commandHelpRequest(args []string) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	path, found := helpChild("", args[0])
	if !found {
		return "", false
	}
	matching := true
	for index := 1; index < len(args); index++ {
		argument := args[index]
		if argument == "--" {
			break
		}
		if argument == "--help" || argument == "-h" || (matching && argument == "help" && len(helpDescendants(path)) > 0) {
			return path, true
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
			}
		}
	}
	return path, false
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

func renderCommandHelp(path, command string) string {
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
		if topic.Details != "" {
			fmt.Fprintf(&output, "\n%s\n", strings.TrimSpace(topic.Details))
		}
		output.WriteString("\nOptions:\n")
		for _, option := range topic.Options {
			label := strings.Join(option.Forms, ", ")
			if option.Value != "" {
				if option.OptionalValue {
					label += " [" + option.Value + "]"
				} else {
					label += " " + option.Value
				}
			}
			fmt.Fprintf(&output, "  %s\n      %s\n", label, option.Description)
		}
		output.WriteString("  -h, --help\n      Show detailed help for this command and all its subcommands.\n")
		if len(topic.Examples) > 0 {
			output.WriteString("\nExamples:\n")
			for _, example := range topic.Examples {
				fmt.Fprintf(&output, "  %s\n", example)
			}
		}
		var children []string
		for _, child := range helpDescendants(current) {
			if helpParent(child) == current {
				children = append(children, child)
			}
		}
		if len(children) > 0 {
			output.WriteString("\nSubcommands (full instructions below):\n")
			for _, child := range children {
				fmt.Fprintf(&output, "  cf %s\n      %s\n", child, commandHelpTopics[child].Summary)
			}
		}
	}
	return renderHelpCommand(output.String(), command)
}
