package app

import (
	"sort"
	"strings"
	"unicode"
)

// Search only on demand. Normal CLI startup need not index the manual.
func searchHelp(query string) []string {
	terms := helpSearchTerms(query)
	if len(terms) == 0 {
		return nil
	}
	var paths []string
	scores := make(map[string]int)
	for path, topic := range commandHelpTopics {
		// Show the simulator once, under the group the user searched for.
		if path == "redirect simulate" && !terms["redirect"] || path == "rule simulate" && terms["redirect"] {
			continue
		}
		// The same AI Gateway actions are available at both depths.
		if strings.HasPrefix(path, "aig billing ") && !terms["billing"] {
			continue
		}
		if terms["billing"] && helpParent(path) == "aig" {
			if _, ok := commandHelpTopics["aig billing "+strings.TrimPrefix(path, "aig ")]; ok {
				continue
			}
		}
		if score := helpScore(path, topic, terms); score > 0 {
			scores[path] = score
			paths = append(paths, path)
		}
	}
	sort.Slice(paths, func(i, j int) bool {
		a, b := paths[i], paths[j]
		if scores[a] != scores[b] {
			return scores[a] > scores[b]
		}
		if da, db := strings.Count(a, " "), strings.Count(b, " "); da != db {
			return da < db
		}
		return a < b
	})
	// Omit incidental mentions when there is a much stronger match.
	for i, path := range paths {
		if i == 8 || scores[path]*4 < scores[paths[0]]*3 {
			return paths[:i]
		}
	}
	return paths
}

func helpSearchTerms(query string) map[string]bool {
	terms := make(map[string]bool)
	fields := strings.Fields(query)
	for i, field := range fields {
		if strings.HasPrefix(field, "-") {
			// An explicit flag must exist as a flag, even if the same word
			// occurs in documentation or as part of a longer option.
			flag, _, _ := strings.Cut(field, "=")
			terms[flag] = true
			continue
		}
		for _, word := range helpWords(field) {
			switch word {
			case "a":
				// In "delete A" and "find A records" this is a DNS type.
				// In "delete a gateway" it is just an article.
				if i == len(fields)-1 || strings.EqualFold(fields[i+1], "record") || strings.EqualFold(fields[i+1], "records") {
					terms["ipv4"] = true
				}
				continue
			case "cf", "help", "how", "do", "i", "an", "the", "to", "for", "by", "with", "in", "on", "of", "from":
				continue
			}
			terms[word] = true
		}
	}
	if terms["top"] && terms["up"] {
		delete(terms, "top")
		delete(terms, "up")
		terms["topup"] = true
	}
	return terms
}

func helpScore(path string, topic commandHelp, terms map[string]bool) int {
	// Each term counts only once. Repeated mentions in long reference
	// pages should never outweigh a command that names the task.
	match := make(map[string]int)
	add := func(text string, weight int) {
		for _, word := range helpWords(text) {
			if terms[word] {
				match[word] = max(match[word], weight)
			}
		}
	}
	// "copy permissions" names copy-permissions, but "topup" is only part
	// of auto-topup. Partial names still match in the usage examples.
	for _, name := range strings.Fields(path) {
		complete := true
		for _, word := range helpWords(name) {
			complete = complete && terms[word]
		}
		if complete {
			add(name, 10)
		}
	}
	for p := path; p != ""; p = helpParent(p) {
		add(strings.Join(commandHelpTopics[p].Aliases, " "), 9)
	}
	add(topic.Summary, 8)
	add(topic.Keywords, 7)
	verb, _, _ := strings.Cut(topic.Summary, " ")
	add(verb, 9)
	add(strings.Join(topic.Usage, " "), 4)
	add(strings.Join(topic.Notes, " "), 2)
	for _, option := range topic.Options {
		for _, form := range option.Forms {
			if terms[form] {
				match[form] = 10
			}
			add(form, 5)
		}
		add(option.Description, 1)
		add(option.Brief, 1)
	}
	details, _, _ := strings.Cut(topic.Details, "Cloudflare documentation:")
	add(details, 1)
	add(strings.Join(topic.Examples, " "), 3)
	if len(match) != len(terms) {
		return 0
	}
	score := 0
	for _, weight := range match {
		score += weight
	}
	return score
}

func helpWords(text string) []string {
	words := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	for i, word := range words {
		if len(word) > 3 && !strings.HasSuffix(word, "ss") && !strings.HasSuffix(word, "us") {
			words[i] = strings.TrimSuffix(word, "s")
		}
	}
	return words
}

// Suggest only an unambiguous sibling, never a placeholder or a command
// from a different part of the tree.
func suggestHelp(parent, word string) string {
	if len(word) < 3 || strings.HasPrefix(word, "-") {
		return ""
	}
	word = strings.ToLower(word)
	if exact, ok := helpChild(parent, word); ok && !strings.HasSuffix(exact, ">") {
		return exact
	}
	suggestion := ""
	for _, path := range helpChildren(parent) {
		name := strings.TrimPrefix(path, parent+" ")
		if strings.HasPrefix(name, "<") {
			continue
		}
		for _, candidate := range append([]string{name}, commandHelpTopics[path].Aliases...) {
			if helpTypo(word, candidate) {
				if suggestion != "" && suggestion != path {
					return ""
				}
				suggestion = path
			}
		}
	}
	return suggestion
}

// Command names are ASCII. Accept a missing, extra, substituted or swapped letter.
func helpTypo(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(b)-len(a) > 1 {
		return false
	}
	for i := 0; i < len(a); i++ {
		if a[i] == b[i] {
			continue
		}
		if len(a) < len(b) {
			return a[i:] == b[i+1:]
		}
		return a[i+1:] == b[i+1:] ||
			(i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:])
	}
	return true
}
