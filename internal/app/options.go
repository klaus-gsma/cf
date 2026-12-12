package app

import "strings"

// Commands that support both preview flags must never consume either as a
// missing option value. Inline --option=value syntax can still pass literals.
func isDryRunFlag(arg string) bool {
	return arg == "--dry-run" || arg == "-n"
}

// requiredOptionValue accepts --flag=value and --flag value. A value
// beginning with a dash must use the inline form so another option cannot
// be swallowed when a value is missing.
func requiredOptionValue(args []string, index *int) (string, error) {
	flag, value, inline := strings.Cut(args[*index], "=")
	if !inline && *index+1 < len(args) && !strings.HasPrefix(args[*index+1], "-") {
		*index++
		value = args[*index]
	}
	if strings.TrimSpace(value) == "" {
		return "", failf("%s requires a non-empty value.", flag)
	}
	return value, nil
}
