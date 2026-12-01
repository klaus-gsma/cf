package app

import (
	"context"
	"os"
	"os/exec"
	"strings"
)

var childCredentialEnvironment = map[string]struct{}{
	"CF_API_TOKEN":         {},
	"CLOUDFLARE_API_TOKEN": {},
	"CF_API_KEY":           {},
	"CLOUDFLARE_API_KEY":   {},
	"CF_API_EMAIL":         {},
	"CLOUDFLARE_EMAIL":     {},
	"CF_CONFIG_FILE":       {},
}

func sanitizedChildEnvironment() []string {
	environment := os.Environ()
	sanitized := make([]string, 0, len(environment))
	for _, entry := range environment {
		name, _, found := strings.Cut(entry, "=")
		if !found || childEnvironmentIsSensitive(name) {
			continue
		}
		sanitized = append(sanitized, entry)
	}
	return sanitized
}

func childEnvironmentIsSensitive(name string) bool {
	name = strings.ToUpper(strings.TrimSpace(name))
	if _, sensitive := childCredentialEnvironment[name]; sensitive {
		return true
	}
	// R2 supports Cloudflare-, R2-, and AWS-compatible credential families.
	// Remove the complete families so new provider selectors cannot silently
	// reintroduce credential discovery in a PATH-resolved helper.
	return strings.HasPrefix(name, "CF_R2_") || strings.HasPrefix(name, "R2_") || strings.HasPrefix(name, "AWS_")
}

func sanitizedCommand(name string, args ...string) *exec.Cmd {
	command := exec.Command(name, args...)
	command.Env = sanitizedChildEnvironment()
	return command
}

func sanitizedCommandContext(ctx context.Context, name string, args ...string) *exec.Cmd {
	command := exec.CommandContext(ctx, name, args...)
	command.Env = sanitizedChildEnvironment()
	return command
}
