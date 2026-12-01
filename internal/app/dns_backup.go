package app

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

type dnsBackupOptions struct {
	subject  string
	zone     string
	file     bool
	filePath string
}

func parseDNSBackupOptions(args []string) (dnsBackupOptions, error) {
	var options dnsBackupOptions
	for index := 0; index < len(args); index++ {
		argument := args[index]
		switch {
		case argument == "--zone":
			if index+1 >= len(args) || strings.TrimSpace(args[index+1]) == "" {
				return options, failf("--zone requires a zone name or ID.")
			}
			if options.zone != "" {
				return options, failf("--zone may only be specified once.")
			}
			index++
			options.zone = args[index]
		case strings.HasPrefix(argument, "--zone="):
			if options.zone != "" {
				return options, failf("--zone may only be specified once.")
			}
			options.zone = strings.TrimSpace(strings.TrimPrefix(argument, "--zone="))
			if options.zone == "" {
				return options, failf("--zone requires a zone name or ID.")
			}
		case argument == "--file":
			if options.file {
				return options, failf("--file may only be specified once.")
			}
			options.file = true
			if options.subject != "" && index+1 < len(args) && !strings.HasPrefix(args[index+1], "-") {
				index++
				options.filePath = strings.TrimSpace(args[index])
				if options.filePath == "" {
					return options, failf("--file path cannot be empty.")
				}
			}
		case strings.HasPrefix(argument, "--file="):
			if options.file {
				return options, failf("--file may only be specified once.")
			}
			options.file = true
			options.filePath = strings.TrimSpace(strings.TrimPrefix(argument, "--file="))
			if options.filePath == "" {
				return options, failf("--file path cannot be empty; use --file without a value for the default name.")
			}
		case strings.HasPrefix(argument, "-"):
			return options, failf("Unknown dns backup option '%s'.", argument)
		default:
			if options.subject != "" {
				return options, failf("dns backup accepts exactly one zone or host.")
			}
			options.subject = argument
		}
	}
	if strings.TrimSpace(options.subject) == "" {
		return options, failf("dns backup requires a zone or host.")
	}
	return options, nil
}

func (a *App) runDNSBackup(args []string) error {
	options, err := parseDNSBackupOptions(args)
	if err != nil {
		return err
	}

	subject, err := normalizeDNSLookupName(options.subject)
	if err != nil {
		return failf("Invalid DNS backup name: %v", err)
	}
	subject = normalizeDNSName(strings.TrimSpace(subject))
	if subject == "" {
		return failf("dns backup requires a non-empty zone or host.")
	}

	zoneHint := strings.TrimSpace(options.zone)
	if zoneHint == "" && isHexID(subject) {
		zoneHint = subject
	}
	zone, err := a.resolveZone(a.ctx, subject, zoneHint)
	if err != nil {
		return err
	}
	zone, err = a.hydrateZoneRef(a.ctx, zone)
	if err != nil {
		return err
	}
	zone.Name = normalizeDNSName(zone.Name)
	if isHexID(subject) && strings.EqualFold(subject, zone.ID) {
		subject = zone.Name
	}
	if !dnsBackupNameWithinZone(subject, zone.Name) {
		return failf("%s is not within zone %s.", subject, zone.Name)
	}

	exported, err := a.fetchDNSBindExport(zone.ID)
	if err != nil {
		return err
	}
	defer os.Remove(exported)
	if subject == zone.Name {
		return a.writeDNSBackupOutput(exported, options, subject)
	}

	filtered, count, err := filterDNSBindExportFile(exported, zone.Name, subject)
	if err != nil {
		return failf("Could not filter Cloudflare's BIND export: %v", err)
	}
	defer os.Remove(filtered)
	if count == 0 {
		return failf("No DNS records found for %s.", subject)
	}
	return a.writeDNSBackupOutput(filtered, options, subject)
}

func (a *App) writeDNSBackupOutput(sourcePath string, options dnsBackupOptions, subject string) error {
	source, err := os.Open(sourcePath)
	if err != nil {
		return fmt.Errorf("open DNS backup spool: %w", err)
	}
	defer source.Close()
	if !options.file {
		if _, err := io.Copy(a.out, source); err != nil {
			return fmt.Errorf("write DNS backup: %w", err)
		}
		return nil
	}

	path := dnsBackupFilePath(options, subject)
	if err := writeAtomicReader(path, 0o600, source); err != nil {
		return fmt.Errorf("write DNS backup to %s: %w", path, err)
	}
	return nil
}

func dnsBackupFilePath(options dnsBackupOptions, subject string) string {
	if options.filePath != "" {
		return options.filePath
	}
	return normalizeDNSName(subject) + ".zone"
}

func dnsBackupNameWithinZone(name, zone string) bool {
	return zone != "" && (name == zone || strings.HasSuffix(name, "."+zone))
}

func (a *App) fetchDNSBindExport(zoneID string) (string, error) {
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records/export", a.client.base, url.PathEscape(zoneID))
	spool, err := os.CreateTemp("", "cf-dns-export-*")
	if err != nil {
		return "", fmt.Errorf("create DNS backup spool: %w", err)
	}
	spoolPath := spool.Name()
	if err := spool.Chmod(0o600); err != nil {
		spool.Close()
		os.Remove(spoolPath)
		return "", fmt.Errorf("secure DNS backup spool: %w", err)
	}
	if err := spool.Close(); err != nil {
		os.Remove(spoolPath)
		return "", fmt.Errorf("prepare DNS backup spool: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(spoolPath)
		}
	}()
	input := request{
		Method:  http.MethodGet,
		URL:     endpoint,
		Headers: []header{{Name: "Accept", Value: "text/plain"}},
		ResponseSink: func() (io.WriteCloser, error) {
			file, err := os.OpenFile(spoolPath, os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return nil, err
			}
			return &syncWriteCloser{File: file}, nil
		},
	}
	result, err := a.client.requestInput(a.ctx, input, 0)
	if err != nil {
		return "", err
	}
	// Small test/custom transports may return the body directly instead of
	// honoring ResponseSink. Keep that supported without changing production's
	// bounded-memory path.
	if result.Body != nil {
		if err := os.WriteFile(spoolPath, result.Body, 0o600); err != nil {
			return "", fmt.Errorf("write DNS backup spool: %w", err)
		}
	}
	if result.Status < 200 || result.Status >= 300 {
		body, readErr := readFilePrefix(spoolPath, 1024*1024)
		if readErr != nil {
			return "", readErr
		}
		return "", cloudflareResponseError(result.Status, http.MethodGet, endpoint, body, false, a.client.auth.headers)
	}
	keep = true
	return spoolPath, nil
}

func filterDNSBindExport(data []byte, defaultOrigin, name string) ([]byte, int, error) {
	input := bytes.NewReader(data)
	var output bytes.Buffer
	count, err := filterDNSBindExportStream(input, &output, defaultOrigin, name)
	if err != nil {
		return nil, 0, err
	}
	if count == 0 {
		return nil, 0, nil
	}
	return output.Bytes(), count, nil
}

func filterDNSBindExportFile(sourcePath, defaultOrigin, name string) (string, int, error) {
	source, err := os.Open(sourcePath)
	if err != nil {
		return "", 0, err
	}
	defer source.Close()
	output, err := os.CreateTemp("", "cf-dns-filtered-*")
	if err != nil {
		return "", 0, err
	}
	outputPath := output.Name()
	keep := false
	defer func() {
		_ = output.Close()
		if !keep {
			_ = os.Remove(outputPath)
		}
	}()
	if err := output.Chmod(0o600); err != nil {
		return "", 0, err
	}
	buffered := bufio.NewWriter(output)
	count, err := filterDNSBindExportStream(source, buffered, defaultOrigin, name)
	if err != nil {
		return "", 0, err
	}
	if err := buffered.Flush(); err != nil {
		return "", 0, err
	}
	if err := output.Sync(); err != nil {
		return "", 0, err
	}
	if err := output.Close(); err != nil {
		return "", 0, err
	}
	if count == 0 {
		return "", 0, nil
	}
	keep = true
	return outputPath, count, nil
}

func filterDNSBindExportStream(input io.ReadSeeker, output io.Writer, defaultOrigin, name string) (int, error) {
	needsOrigin, err := dnsBackupNeedsDefaultOriginReader(input)
	if err != nil {
		return 0, err
	}
	if _, err := input.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	if needsOrigin {
		if _, err := fmt.Fprintf(output, "$ORIGIN %s\n", dnsBackupAbsoluteName(defaultOrigin)); err != nil {
			return 0, err
		}
	}
	state, err := newDNSBindParserState(defaultOrigin)
	if err != nil {
		return 0, err
	}
	matches := 0
	err = walkDNSBindStatements(input, func(statement dnsBindStatement) error {
		record, isRecord, err := state.parse(statement)
		if err != nil {
			return err
		}
		if !isRecord {
			return writeDNSBackupStatement(output, statement, statement.text)
		}
		if normalizeDNSName(record.Name) != name {
			return nil
		}
		text := statement.text
		if statement.ownerOmitted {
			text = dnsBackupAbsoluteName(record.Name) + " " + text
		}
		if err := writeDNSBackupStatement(output, statement, text); err != nil {
			return err
		}
		matches++
		return nil
	})
	if err != nil {
		return 0, err
	}
	return matches, nil
}

func dnsBackupNeedsDefaultOrigin(statements []dnsBindStatement) (bool, error) {
	for _, statement := range statements {
		tokens, err := lexDNSBindStatement(statement.text)
		if err != nil {
			return false, dnsBindLineError(statement.line, err)
		}
		if len(tokens) == 0 {
			continue
		}
		first, err := decodeDNSBindToken(tokens[0])
		if err != nil {
			return false, dnsBindLineError(statement.line, err)
		}
		if strings.EqualFold(first, "$ORIGIN") {
			if len(tokens) != 2 {
				return false, dnsBindLineError(statement.line, fmt.Errorf("$ORIGIN requires one domain name"))
			}
			origin, err := decodeDNSBindToken(tokens[1])
			if err != nil {
				return false, dnsBindLineError(statement.line, err)
			}
			return origin != "." && !strings.HasSuffix(origin, "."), nil
		}
		if !strings.HasPrefix(first, "$") {
			return true, nil
		}
	}
	return true, nil
}

func dnsBackupNeedsDefaultOriginReader(reader io.Reader) (bool, error) {
	needsOrigin := true
	decided := false
	err := walkDNSBindStatements(reader, func(statement dnsBindStatement) error {
		if decided {
			return nil
		}
		tokens, err := lexDNSBindStatement(statement.text)
		if err != nil {
			return dnsBindLineError(statement.line, err)
		}
		if len(tokens) == 0 {
			return nil
		}
		first, err := decodeDNSBindToken(tokens[0])
		if err != nil {
			return dnsBindLineError(statement.line, err)
		}
		if strings.EqualFold(first, "$ORIGIN") {
			if len(tokens) != 2 {
				return dnsBindLineError(statement.line, fmt.Errorf("$ORIGIN requires one domain name"))
			}
			origin, err := decodeDNSBindToken(tokens[1])
			if err != nil {
				return dnsBindLineError(statement.line, err)
			}
			needsOrigin = origin != "." && !strings.HasSuffix(origin, ".")
			decided = true
			return nil
		}
		if !strings.HasPrefix(first, "$") {
			needsOrigin = true
			decided = true
		}
		return nil
	})
	return needsOrigin, err
}

func dnsBackupAbsoluteName(name string) string {
	name = normalizeDNSName(name)
	if name == "" || name == "." {
		return "."
	}
	return name + "."
}

func writeDNSBackupStatement(output io.Writer, statement dnsBindStatement, text string) error {
	if _, err := io.WriteString(output, text); err != nil {
		return err
	}
	for _, comment := range statement.comments {
		comment = strings.TrimSpace(comment)
		if comment == "" {
			continue
		}
		if _, err := io.WriteString(output, " ; "+comment); err != nil {
			return err
		}
	}
	_, err := io.WriteString(output, "\n")
	return err
}

func readFilePrefix(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, limit))
}
