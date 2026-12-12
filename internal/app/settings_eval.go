package app

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	settingsPathPattern      = regexp.MustCompile(`^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*$`)
	settingsSelectorPattern  = regexp.MustCompile(`^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*(?:\.\*)?$`)
	settingsZoneLabelPattern = regexp.MustCompile(`^[A-Za-z0-9*](?:[A-Za-z0-9*-]*[A-Za-z0-9*])?$`)
	settingsListNamePattern  = regexp.MustCompile(`^[A-Za-z0-9_]{1,50}$`)
)

var settingsOperators = map[string]bool{
	"eq": true, "ne": true, "in": true, "not_in": true,
	"contains": true, "not_contains": true,
	"contains_all": true, "not_contains_any": true,
	"min": true, "max": true, "exists": true, "missing": true,
}

type settingsRule struct {
	Raw            map[string]any
	Path           string
	Operator       string
	Value          any
	ValueSet       bool
	Remediation    any
	RemediationSet bool
}

type settingsScope struct {
	AccountID   string
	AccountName string
	Zones       []string
	Lists       []string
}

type settingsBaseline struct {
	Raw   map[string]any
	Name  string
	Rules []settingsRule
	Scope *settingsScope
}

type settingsEvaluation struct {
	// Several rules can constrain the same path. Keep the source rule's
	// position across sorting without adding it to the audit JSON.
	ruleIndex   int
	Account     settingsAccount `json:"account"`
	Zone        settingsZone    `json:"zone"`
	Rule        map[string]any  `json:"rule"`
	Status      string          `json:"status"`
	ActualFound bool            `json:"actual_found"`
	Actual      any             `json:"actual"`
	Reason      string          `json:"reason"`
}

func settingsNormalizeOperator(value string) (string, error) {
	normalized := strings.ReplaceAll(strings.ToLower(value), "-", "_")
	if !settingsOperators[normalized] {
		return "", failf("Unknown settings operator '%s'. Expected eq, ne, in, not_in, contains, not_contains, contains_all, not_contains_any, min, max, exists, or missing.", value)
	}
	return normalized, nil
}

func settingsValidatePath(path string) error {
	if !settingsPathPattern.MatchString(path) {
		return failf("Invalid setting path '%s'. Use dot-separated setting keys.", path)
	}
	return nil
}

func settingsValidateSelector(selector string) error {
	if !settingsSelectorPattern.MatchString(selector) {
		return failf("Invalid setting selector '%s'. Use a dot-separated setting path, optionally ending in '.*'.", selector)
	}
	return nil
}

func settingsParseValue(raw string) any {
	value, err := decodeAny([]byte(raw))
	if err == nil {
		return value
	}
	return raw
}

func settingsParseExpected(operator, raw string) any {
	value := settingsParseValue(raw)
	switch operator {
	case "in", "not_in", "contains_all", "not_contains_any":
		if _, ok := value.([]any); ok {
			return value
		}
		parts := strings.Split(raw, ",")
		result := make([]any, 0, len(parts))
		for _, part := range parts {
			result = append(result, settingsParseValue(strings.TrimSpace(part)))
		}
		return result
	default:
		return value
	}
}

func settingsJSONEqual(left, right any) bool {
	switch left := left.(type) {
	case nil:
		return right == nil
	case json.Number:
		rightNumber, ok := right.(json.Number)
		if !ok {
			return false
		}
		return settingsJSONNumberEqual(left, rightNumber)
	case string:
		rightString, ok := right.(string)
		return ok && left == rightString
	case bool:
		rightBool, ok := right.(bool)
		return ok && left == rightBool
	case []any:
		rightArray, ok := right.([]any)
		if !ok || len(left) != len(rightArray) {
			return false
		}
		for index := range left {
			if !settingsJSONEqual(left[index], rightArray[index]) {
				return false
			}
		}
		return true
	case map[string]any:
		rightMap, ok := right.(map[string]any)
		if !ok || len(left) != len(rightMap) {
			return false
		}
		for key, child := range left {
			other, exists := rightMap[key]
			if !exists || !settingsJSONEqual(child, other) {
				return false
			}
		}
		return true
	default:
		return fmt.Sprint(left) == fmt.Sprint(right) && fmt.Sprintf("%T", left) == fmt.Sprintf("%T", right)
	}
}

// settingsJSONNumberEqual compares JSON numbers by their exact mathematical
// value. This accepts equivalent JSON spellings such as 1, 1.0, and 1e0 while
// avoiding the rounding collisions introduced by float64 conversion.
func settingsJSONNumberEqual(left, right json.Number) bool {
	leftValue, leftOK := new(big.Rat).SetString(left.String())
	rightValue, rightOK := new(big.Rat).SetString(right.String())
	return leftOK && rightOK && leftValue.Cmp(rightValue) == 0
}

func settingsNumber(value any) (float64, bool) {
	switch value := value.(type) {
	case json.Number:
		number, err := strconv.ParseFloat(value.String(), 64)
		return number, err == nil && !math.IsNaN(number)
	case float64:
		return value, !math.IsNaN(value)
	case float32:
		return float64(value), !math.IsNaN(float64(value))
	case int:
		return float64(value), true
	case int64:
		return float64(value), true
	default:
		return 0, false
	}
}

func settingsContains(array []any, expected any) bool {
	for _, item := range array {
		if settingsJSONEqual(item, expected) {
			return true
		}
	}
	return false
}

func settingsLookup(root map[string]any, path string) (any, bool) {
	var current any = root
	for _, key := range strings.Split(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		value, exists := object[key]
		if !exists {
			return nil, false
		}
		current = value
	}
	return current, true
}

func settingsEvaluateLookup(found bool, actual any, rule settingsRule) (string, string) {
	switch rule.Operator {
	case "exists":
		if found {
			return "PASS", "setting exists"
		}
		return "FAIL", "setting is missing"
	case "missing":
		if found {
			return "FAIL", "setting exists"
		}
		return "PASS", "setting is missing"
	}
	if !found {
		return "UNKNOWN", "setting is missing"
	}
	switch rule.Operator {
	case "eq":
		if settingsJSONEqual(actual, rule.Value) {
			return "PASS", "values are equal"
		}
		return "FAIL", "values differ"
	case "ne":
		if !settingsJSONEqual(actual, rule.Value) {
			return "PASS", "values differ"
		}
		return "FAIL", "values are equal"
	case "in", "not_in":
		expected, ok := rule.Value.([]any)
		if !ok {
			return "UNKNOWN", "expected value is not an array"
		}
		matched := settingsContains(expected, actual)
		if (rule.Operator == "in" && matched) || (rule.Operator == "not_in" && !matched) {
			return "PASS", "membership condition matched"
		}
		return "FAIL", "membership condition did not match"
	case "contains", "not_contains":
		matched := false
		supported := true
		switch current := actual.(type) {
		case string:
			expected, ok := rule.Value.(string)
			if !ok {
				supported = false
			} else {
				matched = strings.Contains(current, expected)
			}
		case []any:
			matched = settingsContains(current, rule.Value)
		default:
			supported = false
		}
		if !supported {
			return "UNKNOWN", "contains requires a string or array setting"
		}
		if (rule.Operator == "contains" && matched) || (rule.Operator == "not_contains" && !matched) {
			return "PASS", "containment condition matched"
		}
		return "FAIL", "containment condition did not match"
	case "contains_all", "not_contains_any":
		actualArray, actualOK := actual.([]any)
		expectedArray, expectedOK := rule.Value.([]any)
		if !actualOK || !expectedOK {
			return "UNKNOWN", "array containment requires array values"
		}
		containsAll, containsAny := true, false
		for _, expected := range expectedArray {
			matched := settingsContains(actualArray, expected)
			containsAll = containsAll && matched
			containsAny = containsAny || matched
		}
		if (rule.Operator == "contains_all" && containsAll) || (rule.Operator == "not_contains_any" && !containsAny) {
			return "PASS", "array containment condition matched"
		}
		return "FAIL", "array containment condition did not match"
	case "min", "max":
		actualNumber, actualOK := settingsNumber(actual)
		expectedNumber, expectedOK := settingsNumber(rule.Value)
		if !actualOK || !expectedOK {
			return "UNKNOWN", "numeric comparison requires number values"
		}
		if (rule.Operator == "min" && actualNumber >= expectedNumber) || (rule.Operator == "max" && actualNumber <= expectedNumber) {
			return "PASS", "numeric bound matched"
		}
		return "FAIL", "numeric bound did not match"
	default:
		return "UNKNOWN", "unsupported operator"
	}
}

func settingsEvaluate(inventory []settingsInventoryEntry, baseline *settingsBaseline) []settingsEvaluation {
	results := make([]settingsEvaluation, 0, len(inventory)*len(baseline.Rules))
	for _, entry := range inventory {
		for index, rule := range baseline.Rules {
			result := settingsEvaluation{
				Account: entry.Account, Zone: entry.Zone, Rule: rule.Raw, ruleIndex: index,
				ActualFound: false, Actual: nil,
			}
			if failure := entry.readError(rule.Path); failure != nil {
				result.Status = "UNKNOWN"
				result.Reason = failure.Message
			} else {
				result.Actual, result.ActualFound = settingsLookup(entry.Settings, rule.Path)
				result.Status, result.Reason = settingsEvaluateLookup(result.ActualFound, result.Actual, rule)
			}
			results = append(results, result)
		}
	}
	sort.SliceStable(results, func(i, j int) bool {
		left, right := results[i], results[j]
		return settingsSortKey(left.Account, left.Zone, left.Rule["path"].(string)) < settingsSortKey(right.Account, right.Zone, right.Rule["path"].(string))
	})
	return results
}

func settingsRemediationSatisfies(rule settingsRule) bool {
	if !rule.RemediationSet {
		return true
	}
	switch rule.Operator {
	case "eq":
		return settingsJSONEqual(rule.Remediation, rule.Value)
	case "ne":
		return !settingsJSONEqual(rule.Remediation, rule.Value)
	case "in":
		values, ok := rule.Value.([]any)
		return ok && settingsContains(values, rule.Remediation)
	case "not_in":
		values, ok := rule.Value.([]any)
		return ok && !settingsContains(values, rule.Remediation)
	case "contains", "not_contains":
		matched := false
		switch remediation := rule.Remediation.(type) {
		case string:
			expected, ok := rule.Value.(string)
			if !ok {
				return false
			}
			matched = strings.Contains(remediation, expected)
		case []any:
			matched = settingsContains(remediation, rule.Value)
		default:
			return false
		}
		if rule.Operator == "contains" {
			return matched
		}
		return !matched
	case "contains_all", "not_contains_any":
		expected, expectedOK := rule.Value.([]any)
		remediation, remediationOK := rule.Remediation.([]any)
		if !expectedOK || !remediationOK {
			return false
		}
		if rule.Operator == "contains_all" {
			for _, item := range expected {
				if !settingsContains(remediation, item) {
					return false
				}
			}
			return true
		}
		for _, item := range expected {
			if settingsContains(remediation, item) {
				return false
			}
		}
		return true
	case "min", "max":
		expected, expectedOK := settingsNumber(rule.Value)
		remediation, remediationOK := settingsNumber(rule.Remediation)
		if !expectedOK || !remediationOK {
			return false
		}
		if rule.Operator == "min" {
			return remediation >= expected
		}
		return remediation <= expected
	case "exists":
		return true
	default:
		return false
	}
}

func settingsValidateBaselineObject(root any) (*settingsBaseline, []string) {
	object, ok := root.(map[string]any)
	if !ok {
		return nil, []string{"The baseline root must be a JSON object."}
	}
	errors := make([]string, 0)
	version, versionOK := settingsNumber(object["schema_version"])
	if !versionOK || version != 1 {
		errors = append(errors, "schema_version must be 1.")
	}
	name, nameOK := object["name"].(string)
	if !nameOK || name == "" {
		errors = append(errors, "name must be a non-empty string.")
	}
	rawRules, rulesOK := object["rules"].([]any)
	if !rulesOK {
		errors = append(errors, "rules must be an array.")
	} else if len(rawRules) == 0 {
		errors = append(errors, "rules must contain at least one rule.")
	} else if len(rawRules) > 1000 {
		errors = append(errors, "rules must contain at most 1000 rules.")
	}

	var scope *settingsScope
	if rawScope, present := object["scope"]; present && rawScope != nil {
		scopeObject, scopeOK := rawScope.(map[string]any)
		if !scopeOK {
			errors = append(errors, "scope must be an object when present.")
		} else {
			scope = &settingsScope{}
			accountObject, accountOK := scopeObject["account"].(map[string]any)
			if !accountOK {
				errors = append(errors, "scope.account must be an object.")
			} else {
				accountID, idOK := accountObject["id"].(string)
				if !idOK || !isHexID(accountID) {
					errors = append(errors, "scope.account.id must be a 32-character Cloudflare account ID.")
				} else {
					scope.AccountID = accountID
				}
				if rawAccountName, present := accountObject["name"]; present && rawAccountName != nil {
					accountName, nameOK := rawAccountName.(string)
					if !nameOK || accountName == "" {
						errors = append(errors, "scope.account.name must be a non-empty string when present.")
					} else {
						scope.AccountName = accountName
					}
				}
			}
			scope.Zones, errors = settingsValidateScopeStrings(scopeObject, "zones", errors, settingsValidZoneSelector,
				"scope.zones must be an array when present.",
				"scope.zones must contain only exact zone names, zone IDs, or domain wildcards.",
				"scope.zones must not contain duplicates.")
			scope.Lists, errors = settingsValidateScopeStrings(scopeObject, "lists", errors, func(value string) bool { return settingsListNamePattern.MatchString(value) },
				"scope.lists must be an array when present.",
				"scope.lists must contain exact Rules List names without a leading $ or wildcards.",
				"scope.lists must not contain duplicates.")
			if len(scope.Zones)+len(scope.Lists) == 0 {
				errors = append(errors, "scope must contain at least one zone or Rules List.")
			}
		}
	}

	rules := make([]settingsRule, 0, len(rawRules))
	if rulesOK {
		for index, rawRule := range rawRules {
			ruleObject, ruleOK := rawRule.(map[string]any)
			if !ruleOK {
				errors = append(errors, fmt.Sprintf("rules[%d] must be an object.", index))
				continue
			}
			rule := settingsRule{Raw: ruleObject}
			rule.Path, _ = ruleObject["path"].(string)
			rule.Operator, _ = ruleObject["operator"].(string)
			rule.Value, rule.ValueSet = ruleObject["value"]
			rule.Remediation, rule.RemediationSet = ruleObject["remediation"]
			if !settingsPathPattern.MatchString(rule.Path) {
				errors = append(errors, fmt.Sprintf("rules[%d].path must be a dot-separated setting path.", index))
			}
			if !settingsOperators[rule.Operator] {
				errors = append(errors, fmt.Sprintf("rules[%d].operator is not supported.", index))
			}
			if rawName, present := ruleObject["name"]; present && rawName != nil {
				if name, ok := rawName.(string); !ok || name == "" {
					errors = append(errors, fmt.Sprintf("rules[%d].name must be a non-empty string when present.", index))
				}
			}
			if rawSeverity, present := ruleObject["severity"]; present && rawSeverity != nil {
				severity, ok := rawSeverity.(string)
				if !ok || (severity != "error" && severity != "warning") {
					errors = append(errors, fmt.Sprintf("rules[%d].severity must be error or warning.", index))
				}
			}
			switch rule.Operator {
			case "exists", "missing":
				if rule.ValueSet {
					errors = append(errors, fmt.Sprintf("rules[%d] must not include value for %s.", index, rule.Operator))
				}
			default:
				if !rule.ValueSet {
					errors = append(errors, fmt.Sprintf("rules[%d] must include value for %s.", index, rule.Operator))
				} else if rule.Operator == "in" || rule.Operator == "not_in" || rule.Operator == "contains_all" || rule.Operator == "not_contains_any" {
					if _, ok := rule.Value.([]any); !ok {
						errors = append(errors, fmt.Sprintf("rules[%d].value must be an array for %s.", index, rule.Operator))
					}
				} else if rule.Operator == "min" || rule.Operator == "max" {
					if _, ok := settingsNumber(rule.Value); !ok {
						errors = append(errors, fmt.Sprintf("rules[%d].value must be a number for %s.", index, rule.Operator))
					}
				}
			}
			if rule.Operator == "missing" && rule.RemediationSet {
				errors = append(errors, fmt.Sprintf("rules[%d] must not include remediation for missing.", index))
			} else if !settingsRemediationSatisfies(rule) {
				errors = append(errors, fmt.Sprintf("rules[%d].remediation does not satisfy its rule.", index))
			}
			rules = append(rules, rule)
		}
	}
	return &settingsBaseline{Raw: object, Name: name, Rules: rules, Scope: scope}, errors
}

func settingsValidateScopeStrings(scope map[string]any, key string, errors []string, valid func(string) bool, typeError, valueError, duplicateError string) ([]string, []string) {
	raw, present := scope[key]
	if !present || raw == nil {
		return nil, errors
	}
	array, ok := raw.([]any)
	if !ok {
		return nil, append(errors, typeError)
	}
	values := make([]string, 0, len(array))
	seen := make(map[string]bool)
	invalid, duplicate := false, false
	for _, item := range array {
		value, ok := item.(string)
		if !ok || !valid(value) {
			invalid = true
			continue
		}
		if seen[value] {
			duplicate = true
		}
		seen[value] = true
		values = append(values, value)
	}
	if invalid {
		errors = append(errors, valueError)
	}
	if duplicate {
		errors = append(errors, duplicateError)
	}
	return values, errors
}

func settingsValidZoneSelector(selector string) bool {
	if isHexID(selector) {
		return true
	}
	if len(selector) == 0 || len(selector) > 253 || !strings.Contains(selector, ".") || strings.HasPrefix(selector, ".") || strings.HasSuffix(selector, ".") || strings.Contains(selector, "..") {
		return false
	}
	for _, label := range strings.Split(selector, ".") {
		if !settingsZoneLabelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func settingsClone(value any) any {
	switch value := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(value))
		for key, child := range value {
			result[key] = settingsClone(child)
		}
		return result
	case []any:
		result := make([]any, len(value))
		for index, child := range value {
			result[index] = settingsClone(child)
		}
		return result
	default:
		return value
	}
}

func settingsSetPath(root map[string]any, path string, value any) {
	parts := strings.Split(path, ".")
	current := root
	for _, key := range parts[:len(parts)-1] {
		next, ok := current[key].(map[string]any)
		if !ok {
			next = make(map[string]any)
			current[key] = next
		}
		current = next
	}
	current[parts[len(parts)-1]] = settingsClone(value)
}

func settingsFlattenLeaves(value any, prefix []string, output *[]settingsLeaf) {
	if object, ok := value.(map[string]any); ok {
		keys := sortedKeys(object)
		for _, key := range keys {
			settingsFlattenLeaves(object[key], append(append([]string(nil), prefix...), key), output)
		}
		return
	}
	*output = append(*output, settingsLeaf{Path: strings.Join(prefix, "."), Value: value})
}

func settingsValueType(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case json.Number, float64, float32, int, int64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "unknown"
	}
}
