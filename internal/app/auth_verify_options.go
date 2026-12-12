package app

import "strings"

type authVerifyOptions struct {
	account, tokenFile     string
	accountSet, jsonOutput bool
}

func parseAuthVerifyOptions(args []string) (authVerifyOptions, error) {
	var o authVerifyOptions
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--json" {
			o.jsonOutput = true
			continue
		}
		name, value, inline := strings.Cut(arg, "=")
		if name == "--account-id" {
			name = "--account"
		}
		if name != "--account" && name != "--token-file" {
			return o, failf("Unknown auth verify argument: %s", arg)
		}
		if seen[name] {
			return o, failf("%s was specified more than once.", name)
		}
		seen[name] = true
		if !inline {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return o, failf("%s requires a value.", name)
			}
			i++
			value = args[i]
		}
		if strings.TrimSpace(value) == "" {
			return o, failf("%s requires a non-empty value.", name)
		}
		if name == "--account" {
			o.account, o.accountSet = strings.TrimSpace(value), true
		} else {
			o.tokenFile = value
		}
	}
	return o, nil
}

// A supplied secret file provides its own authentication. Defer validation to
// the command parser without requiring unrelated credentials from the environment.
func tokenFileVerificationRequested(args []string) bool {
	if len(args) < 3 || (args[0] != "auth" && args[0] != "token") || args[1] != "verify" {
		return false
	}
	for _, arg := range args[2:] {
		if arg == "--" {
			break
		}
		if arg == "--token-file" || strings.HasPrefix(arg, "--token-file=") {
			return true
		}
	}
	return false
}
