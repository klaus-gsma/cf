package app

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const dotEnvMaxLineBytes = 1024 * 1024

type Environment struct {
	values     map[string]string
	explicit   map[string]string
	configFile string
	scriptDir  string
}

func loadEnvironment() (*Environment, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate executable: %w", err)
	}
	if resolved, resolveErr := filepath.EvalSymlinks(executable); resolveErr == nil {
		executable = resolved
	}
	scriptDir := filepath.Dir(executable)
	configFile := os.Getenv("CF_CONFIG_FILE")
	if configFile == "" {
		configFile = filepath.Join(scriptDir, ".env")
	}

	process := make(map[string]string)
	for _, item := range os.Environ() {
		name, value, ok := strings.Cut(item, "=")
		if ok {
			process[name] = value
		}
	}

	explicit := make(map[string]string, len(process))
	values := make(map[string]string, len(process))
	for name, value := range process {
		explicit[name] = value
		values[name] = value
	}
	if parsed, parseErr := parseDotEnv(configFile, values); parseErr != nil {
		return nil, parseErr
	} else {
		for name, value := range parsed {
			values[name] = value
		}
	}
	for name, value := range explicit {
		values[name] = value
	}

	applyAlias := func(short, standard string) {
		if _, shortWasExplicit := explicit[short]; shortWasExplicit {
			return
		}
		if value, standardWasExplicit := explicit[standard]; standardWasExplicit {
			values[short] = value
			return
		}
		if values[short] == "" && values[standard] != "" {
			values[short] = values[standard]
		}
	}
	applyAlias("CF_API_TOKEN", "CLOUDFLARE_API_TOKEN")
	applyAlias("CF_API_KEY", "CLOUDFLARE_API_KEY")
	applyAlias("CF_API_EMAIL", "CLOUDFLARE_EMAIL")

	return &Environment{
		values: values, explicit: explicit, configFile: configFile, scriptDir: scriptDir,
	}, nil
}

func parseDotEnv(path string, inherited map[string]string) (map[string]string, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read config file %s: %w", path, err)
	}
	defer file.Close()

	parsed := make(map[string]string)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), dotEnvMaxLineBytes)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		name, raw, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !ok || !validEnvName(name) {
			return nil, fmt.Errorf("invalid config assignment at %s:%d", path, lineNumber)
		}
		value, valueErr := parseDotEnvValue(strings.TrimSpace(raw), inherited, parsed)
		if valueErr != nil {
			return nil, fmt.Errorf("invalid config value at %s:%d: %w", path, lineNumber, valueErr)
		}
		parsed[name] = value
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read config file %s: %w", path, err)
	}
	return parsed, nil
}

func validEnvName(name string) bool {
	if name == "" || !((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z') || name[0] == '_') {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func parseDotEnvValue(raw string, inherited, parsed map[string]string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if raw[0] == '\'' {
		value, err := quotedDotEnvValue(raw, '\'')
		return value, err
	}
	if raw[0] == '"' {
		quoted, err := quotedDotEnvValue(raw, '"')
		if err != nil {
			return "", err
		}
		value, err := strconv.Unquote(`"` + quoted + `"`)
		if err != nil {
			return "", err
		}
		return expandEnv(value, inherited, parsed), nil
	}
	if comment := strings.Index(raw, " #"); comment >= 0 {
		raw = strings.TrimSpace(raw[:comment])
	}
	return expandEnv(raw, inherited, parsed), nil
}

func quotedDotEnvValue(raw string, quote byte) (string, error) {
	for index := 1; index < len(raw); index++ {
		if quote == '"' && raw[index] == '\\' {
			index++
			continue
		}
		if raw[index] != quote {
			continue
		}
		remainder := raw[index+1:]
		if remainder != "" {
			if remainder[0] != ' ' && remainder[0] != '\t' {
				return "", errors.New("unexpected characters after quoted value")
			}
			remainder = strings.TrimSpace(remainder)
			if remainder != "" && !strings.HasPrefix(remainder, "#") {
				return "", errors.New("unexpected characters after quoted value")
			}
		}
		return raw[1:index], nil
	}
	if quote == '\'' {
		return "", errors.New("unterminated single quote")
	}
	return "", errors.New("unterminated double quote")
}

func expandEnv(value string, inherited, parsed map[string]string) string {
	lookup := func(name string) (string, bool) {
		// Process values have the same precedence while expanding dotenv
		// assignments as they do in the final environment. Otherwise an
		// earlier dotenv assignment can indirectly override a process-selected
		// path through a later ${NAME} expansion.
		if result, ok := inherited[name]; ok {
			return result, true
		}
		result, ok := parsed[name]
		return result, ok
	}
	var result strings.Builder
	for index := 0; index < len(value); {
		if value[index] != '$' || index+1 >= len(value) {
			result.WriteByte(value[index])
			index++
			continue
		}
		if value[index+1] == '{' {
			end := envExpansionEnd(value, index+2)
			if end < 0 {
				result.WriteByte(value[index])
				index++
				continue
			}
			expression := value[index+2 : end]
			name, fallback, hasFallback := strings.Cut(expression, ":-")
			if !validEnvName(name) {
				result.WriteString(value[index : end+1])
				index = end + 1
				continue
			}
			resolved, present := lookup(name)
			if hasFallback && (!present || resolved == "") {
				resolved = expandEnv(fallback, inherited, parsed)
			}
			result.WriteString(resolved)
			index = end + 1
			continue
		}
		nameStart := index + 1
		if !envNameStart(value[nameStart]) {
			// Keep command substitutions, shell-special parameters, and malformed
			// expansions literal. This parser never evaluates shell syntax.
			result.WriteByte('$')
			index++
			continue
		}
		nameEnd := nameStart + 1
		for nameEnd < len(value) && envNameByte(value[nameEnd]) {
			nameEnd++
		}
		resolved, _ := lookup(value[nameStart:nameEnd])
		result.WriteString(resolved)
		index = nameEnd
	}
	return result.String()
}

func envNameStart(value byte) bool {
	return value == '_' || value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z'
}

func envNameByte(value byte) bool {
	return envNameStart(value) || value >= '0' && value <= '9'
}

func envExpansionEnd(value string, start int) int {
	depth := 1
	for index := start; index < len(value); index++ {
		if value[index] == '$' && index+1 < len(value) && value[index+1] == '{' {
			depth++
			index++
			continue
		}
		if value[index] == '}' {
			depth--
			if depth == 0 {
				return index
			}
		}
	}
	return -1
}

func (e *Environment) Get(name string) string { return e.values[name] }
func (e *Environment) ConfigFile() string     { return e.configFile }
func (e *Environment) ScriptDir() string      { return e.scriptDir }

func (e *Environment) IsExplicit(name string) bool {
	_, ok := e.explicit[name]
	return ok
}

func (e *Environment) Set(name, value string) { e.values[name] = value }
