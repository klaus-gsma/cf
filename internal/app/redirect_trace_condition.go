package app

import (
	"fmt"
	"net/url"
	"strings"
)

// Lowest precedence first. Parenthesized expressions have their own token
// list, so operators in strings or nested groups cannot split this level.
var traceLogic = [][2]string{{"or", "||"}, {"xor", "^^"}, {"and", "&&"}}

func (terms traceTerms) matches(u *url.URL) (bool, error) {
	for _, op := range traceLogic {
		parts := terms.split(op[0], op[1])
		if parts == nil {
			continue
		}
		result := op[0] == "and"
		var unknown error
		for _, part := range parts {
			match, err := part.matches(u)
			if err != nil {
				if unknown == nil {
					unknown = err
				}
				continue
			}
			// An unknown term is harmless if another term determines
			// the answer, e.g. a nonmatching host AND a country test.
			switch op[0] {
			case "or":
				if match {
					return true, nil
				}
			case "and":
				if !match {
					return false, nil
				}
			case "xor":
				result = result != match
			}
		}
		return result, unknown
	}

	negate := false
	for len(terms) > 0 && (terms[0].word == "not" || terms[0].word == "!") {
		negate = !negate
		terms = terms[1:]
	}
	match, err := terms.predicate(u)
	return match != negate, err
}

func (terms traceTerms) predicate(u *url.URL) (bool, error) {
	if len(terms) == 0 {
		return false, fmt.Errorf("Missing condition.")
	}
	name := terms[0].word
	if len(terms) == 1 {
		switch name {
		case "true", "false":
			return name == "true", nil
		case "ssl":
			return u.Scheme == "https", nil
		case "(":
			return terms[0].group.matches(u)
		default:
			return false, fmt.Errorf("The simulator cannot evaluate the condition %s from the URL.", name)
		}
	}
	left := 1
	if terms[1].word == "(" {
		left = 2
		if name == "starts_with" || name == "ends_with" {
			args := terms[1].group.arguments()
			if len(terms) != 2 || len(args) != 2 {
				return false, fmt.Errorf("Unsupported arguments to %s().", name)
			}
			source, err := args[0].value(u)
			if err != nil {
				return false, err
			}
			test, err := args[1].value(u)
			if err != nil {
				return false, err
			}
			if name == "starts_with" {
				return strings.HasPrefix(source, test), nil
			}
			return strings.HasSuffix(source, test), nil
		}
	}
	source, err := terms[:left].value(u)
	if err != nil {
		return false, err
	}
	if left == len(terms) {
		return false, fmt.Errorf("Missing comparison for %s.", name)
	}
	operator := terms[left].word
	rhs := terms[left+1:]
	if operator == "strict" && len(rhs) > 0 && rhs[0].word == "wildcard" {
		operator = "strict wildcard"
		rhs = rhs[1:]
	}
	switch operator {
	case "in":
		if len(rhs) != 1 || rhs[0].word != "{" {
			return false, fmt.Errorf("The simulator only supports inline string sets with in.")
		}
		found := false
		for _, item := range rhs[0].group {
			if item.word != "" {
				return false, fmt.Errorf("Expected a string in the inline set for %s.", name)
			}
			found = found || item.value == source
		}
		return found, nil
	case "eq", "==", "ne", "!=", "contains", "wildcard", "strict wildcard":
	default:
		return false, fmt.Errorf("The simulator does not support the %q operator.", operator)
	}
	value, err := rhs.value(u)
	if err != nil {
		return false, err
	}
	switch operator {
	case "eq", "==":
		return source == value, nil
	case "ne", "!=":
		return source != value, nil
	case "contains":
		return strings.Contains(source, value), nil
	default:
		re, err := traceWildcard(value, operator == "strict wildcard")
		if err != nil {
			return false, fmt.Errorf("Invalid wildcard: %w.", err)
		}
		return re.MatchString(source), nil
	}
}
