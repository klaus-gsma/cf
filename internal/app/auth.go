package app

import "strings"

type authMode int

const (
	authNone authMode = iota
	authToken
	authGlobalKey
)

type authConfig struct {
	mode    authMode
	token   string
	key     string
	email   string
	headers []header
}

func configureAuth(env *Environment, required bool) (authConfig, error) {
	token := env.Get("CF_API_TOKEN")
	key := env.Get("CF_API_KEY")
	email := env.Get("CF_API_EMAIL")
	containsNewline := func(value string) bool {
		return strings.ContainsAny(value, "\r\n")
	}
	if token != "" {
		if containsNewline(token) {
			if !required {
				return authConfig{}, nil
			}
			return authConfig{}, failf("Cloudflare API credentials must not contain newlines.")
		}
		return authConfig{
			mode: authToken, token: token,
			headers: []header{{Name: "Authorization", Value: "Bearer " + token}},
		}, nil
	}
	if key != "" || email != "" {
		if key == "" || email == "" {
			if !required {
				return authConfig{}, nil
			}
			return authConfig{}, failf("Global API Key authentication requires both CLOUDFLARE_API_KEY and CLOUDFLARE_EMAIL (or CF_API_KEY and CF_API_EMAIL).")
		}
		if containsNewline(key) || containsNewline(email) {
			if !required {
				return authConfig{}, nil
			}
			return authConfig{}, failf("Cloudflare API credentials must not contain newlines.")
		}
		return authConfig{
			mode: authGlobalKey, key: key, email: email,
			headers: []header{{Name: "X-Auth-Email", Value: email}, {Name: "X-Auth-Key", Value: key}},
		}, nil
	}
	if required {
		return authConfig{}, failf("Set CF_API_TOKEN/CLOUDFLARE_API_TOKEN, or both CLOUDFLARE_API_KEY and CLOUDFLARE_EMAIL.")
	}
	return authConfig{}, nil
}

func (a authConfig) redactedHeaders() []header {
	switch a.mode {
	case authToken:
		return []header{{Name: "Authorization", Value: "Bearer <redacted>"}}
	case authGlobalKey:
		return []header{{Name: "X-Auth-Email", Value: "<redacted>"}, {Name: "X-Auth-Key", Value: "<redacted>"}}
	default:
		return nil
	}
}
