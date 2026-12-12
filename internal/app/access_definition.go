package app

import (
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"
	"unicode"
)

type accessPolicyDefinition struct {
	id         string
	precedence int
	body       map[string]any
}

type accessDefinition struct {
	body     map[string]any
	policies []accessPolicyDefinition
}

func readAccessDefinition(path string, stdin io.Reader) (accessDefinition, error) {
	var definition accessDefinition
	reader := stdin
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return definition, fmt.Errorf("open Access definition: %w", err)
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return definition, failf("--file must name a regular JSON file or - for stdin.")
		}
		reader = file
	}
	const maxDefinitionBytes = 1 << 20
	data, err := io.ReadAll(io.LimitReader(reader, maxDefinitionBytes+1))
	if err != nil {
		return definition, fmt.Errorf("read Access definition: %w", err)
	}
	if len(data) > maxDefinitionBytes {
		return definition, failf("Access definition exceeds 1 MiB.")
	}
	return parseAccessDefinition(data)
}

func parseAccessDefinition(data []byte) (accessDefinition, error) {
	var definition accessDefinition
	if err := decodeJSON(data, &definition.body); err != nil || len(definition.body) == 0 {
		return definition, failf("Access definition must contain one non-empty JSON object.")
	}
	body := definition.body
	if !accessValidText(body["name"]) {
		return definition, failf("Access definition requires a non-empty application name.")
	}
	if body["type"] != "self_hosted" {
		return definition, failf("cf access currently supports type self_hosted with public destinations.")
	}
	if duration, present := body["session_duration"]; present && !accessValidDuration(duration) {
		return definition, failf("Access session_duration must be a non-negative duration such as 24h or 2h45m. Use hours for days.")
	}
	for _, field := range []string{"id", "aud", "created_at", "updated_at", "self_hosted_domains"} {
		if _, present := body[field]; present {
			return definition, failf("Do not include %s in an Access definition; use destinations for public hostnames.", field)
		}
	}
	var primary string
	var err error
	if raw, present := body["domain"]; present {
		value, ok := raw.(string)
		if !ok {
			return definition, failf("Access domain must be a hostname or hostname/path.")
		}
		primary, err = normalizeAccessURI(value)
		if err != nil {
			return definition, err
		}
	}
	destinations, ok := body["destinations"].([]any)
	if !ok || len(destinations) == 0 {
		if _, present := body["destinations"]; present || primary == "" {
			return definition, failf("Access definition requires a domain or a non-empty destinations array.")
		}
		destinations = []any{map[string]any{"type": "public", "uri": primary}}
	}
	seenURIs := map[string]bool{}
	for _, raw := range destinations {
		destination, ok := raw.(map[string]any)
		if !ok || destination["type"] != "public" {
			return definition, failf("Every Access destination must have type public and a uri.")
		}
		value, ok := destination["uri"].(string)
		if !ok {
			return definition, failf("Every public Access destination requires a uri.")
		}
		uri, err := normalizeAccessURI(value)
		if err != nil {
			return definition, err
		}
		if seenURIs[uri] {
			return definition, failf("Duplicate Access destination %q.", uri)
		}
		destination["uri"] = uri
		seenURIs[uri] = true
		if primary == "" {
			primary = uri
		}
	}
	if !seenURIs[primary] {
		return definition, failf("The primary Access domain must also appear in destinations.")
	}
	body["domain"], body["destinations"] = primary, destinations
	policies, ok := body["policies"].([]any)
	if !ok || len(policies) == 0 {
		return definition, failf("Access definition requires a non-empty policies array.")
	}
	seenPrecedence, seenIDs := map[int]bool{}, map[string]bool{}
	for index, raw := range policies {
		policy, ok := raw.(map[string]any)
		if !ok || len(policy) == 0 {
			return definition, failf("Each Access policy must be a policy definition or an id reference.")
		}
		item := accessPolicyDefinition{precedence: index + 1}
		if raw, present := policy["precedence"]; present {
			n, ok := parseJSONNumber(raw)
			if !ok || n < 1 || n > math.MaxInt32 || math.Trunc(n) != n {
				return definition, failf("Access policy precedence must be a positive integer.")
			}
			item.precedence = int(n)
		}
		if seenPrecedence[item.precedence] {
			return definition, failf("Access policy precedence must be unique within the application.")
		}
		seenPrecedence[item.precedence] = true
		if raw, present := policy["id"]; present {
			id, ok := raw.(string)
			if !ok || !accessValidID(id) {
				return definition, failf("Access policy references require a valid policy ID.")
			}
			for field := range policy {
				if field != "id" && field != "precedence" {
					return definition, failf("An Access policy id reference may contain only id and precedence; definitions must omit id.")
				}
			}
			if seenIDs[id] {
				return definition, failf("An Access policy may be attached only once.")
			}
			seenIDs[id], item.id = true, id
		} else {
			if !accessValidText(policy["name"]) {
				return definition, failf("New Access policies require a non-empty name.")
			}
			if duration := policy["session_duration"]; duration != nil && !accessValidDuration(duration) {
				return definition, failf("Access policy %d session_duration must be a non-negative duration such as 24h or 2h45m.", index+1)
			}
			switch policy["decision"] {
			case "allow", "deny", "bypass", "non_identity":
			default:
				return definition, failf("Access policy decision must be allow, deny, bypass, or non_identity.")
			}
			for _, field := range []string{"include", "exclude", "require"} {
				raw, present := policy[field]
				if !present && field != "include" {
					continue
				}
				rules, ok := raw.([]any)
				if !ok || field == "include" && len(rules) == 0 {
					return definition, failf("Access policy %s must be an array; include must not be empty.", field)
				}
				for _, raw := range rules {
					rule, ok := raw.(map[string]any)
					if !ok || len(rule) != 1 {
						return definition, failf("Each Access policy rule must contain one selector.")
					}
				}
			}
			if _, present := policy["reusable"]; present {
				return definition, failf("Do not include reusable in a policy definition; new policies use the reusable-policy API.")
			}
			delete(policy, "precedence")
			item.body = policy
		}
		definition.policies = append(definition.policies, item)
	}
	delete(body, "policies")
	return definition, nil
}

func accessValidText(raw any) bool {
	value, ok := raw.(string)
	return ok && strings.TrimSpace(value) != "" && strings.IndexFunc(value, unicode.IsControl) < 0
}

// Access accepts Go duration units through hours, including compound values.
// Zero means an immediate timeout.
func accessValidDuration(raw any) bool {
	value, ok := raw.(string)
	if !ok || strings.HasPrefix(value, "-") {
		return false
	}
	_, err := time.ParseDuration(value)
	return err == nil
}

func normalizeAccessURI(value string) (string, error) {
	if value == "" || strings.ContainsAny(value, ":@?#\\") || strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", failf("Access destinations must be hostnames or hostname/paths without a scheme, port, query, or fragment.")
	}
	host, path, hasPath := strings.Cut(value, "/")
	prefix := ""
	if strings.HasPrefix(host, "*.") {
		prefix, host = "*.", strings.TrimPrefix(host, "*.")
	}
	host, err := normalizeCacheHost(host)
	if err != nil || !strings.Contains(host, ".") {
		return "", failf("Invalid public Access hostname in %q.", value)
	}
	value = prefix + host
	if hasPath {
		value += "/" + path
	}
	return value, nil
}
