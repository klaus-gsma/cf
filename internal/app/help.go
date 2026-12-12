package app

import (
	"os"
	"path/filepath"
	"strings"
)

var helpCommandName = helpExecutableName(os.Args[0])

func helpExecutableName(argv0 string) string {
	name := filepath.Base(argv0)
	if name == "" || name == "." || strings.HasSuffix(name, ".test") {
		return "cf"
	}
	return name
}

func renderHelpCommand(text, command string) string {
	var rendered strings.Builder
	for offset := 0; offset < len(text); {
		relative := strings.Index(text[offset:], "cf")
		if relative < 0 {
			rendered.WriteString(text[offset:])
			break
		}
		index := offset + relative
		rendered.WriteString(text[offset:index])
		if helpCommandBoundaryBefore(text, index) && helpCommandBoundaryAfter(text, index+2) {
			rendered.WriteString(command)
		} else {
			rendered.WriteString("cf")
		}
		offset = index + 2
	}
	return rendered.String()
}

func helpCommandBoundaryBefore(text string, index int) bool {
	if index == 0 {
		return true
	}
	switch text[index-1] {
	case ' ', '\t', '\n', '(', '|', '`':
		return true
	default:
		return false
	}
}

func helpCommandBoundaryAfter(text string, index int) bool {
	if index == len(text) {
		return true
	}
	switch text[index] {
	case ' ', '\t', '\n', ')', '`', ',', ';', ':':
		return true
	default:
		return false
	}
}
