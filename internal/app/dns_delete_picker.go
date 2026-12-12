package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
)

type dnsRecordPicker int

const (
	dnsDeletePicker dnsRecordPicker = iota
	dnsUpdatePicker
	dnsCopyPicker
)

func (a *App) selectDNSRecordsForDeletion(records []map[string]any) ([]int, error) {
	return a.selectDNSRecords(records, dnsDeletePicker)
}

func (a *App) selectDNSRecordForUpdate(records []map[string]any) (int, error) {
	return a.selectDNSRecord(records, dnsUpdatePicker)
}

func (a *App) selectDNSRecord(records []map[string]any, picker dnsRecordPicker) (int, error) {
	selected, err := a.selectDNSRecords(records, picker)
	if err != nil {
		return -1, err
	}
	if len(selected) != 1 {
		return -1, failf("Select exactly one DNS record.")
	}
	return selected[0], nil
}

func (a *App) selectDNSRecords(records []map[string]any, picker dnsRecordPicker) (chosen []int, err error) {
	if len(records) == 0 {
		return nil, plainExitf(1, "Cancelled.")
	}
	input, inputOK := a.in.(*os.File)
	output, outputOK := a.err.(*os.File)
	if !inputOK || !outputOK || !isInputTerminal(input) || !isTerminal(output) {
		return nil, picker.terminalRequired()
	}

	mode, err := stty(a.ctx, input, "-g")
	if errors.Is(err, exec.ErrNotFound) {
		return picker.chooseNumbers(a.in, a.err, records)
	}
	if err != nil || mode == "" {
		return nil, picker.terminalRequired()
	}
	if _, err := stty(a.ctx, output, "-g"); err != nil {
		return nil, picker.terminalRequired()
	}
	if os.Getenv("TERM") == "dumb" {
		return picker.chooseNumbers(a.in, a.err, records)
	}

	rows, columns := terminalDimensions(a.ctx, output)
	if rows < 12 || columns < 36 {
		return picker.chooseNumbers(a.in, a.err, records)
	}

	ctx, stop := signal.NotifyContext(a.ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	screen := false
	defer func() {
		// Restore the terminal even when cancellation triggered the return.
		_, restoreErr := stty(context.Background(), input, mode)
		if screen {
			_, screenErr := io.WriteString(a.err, "\x1b[?25h\x1b[?1049l")
			if err == nil && screenErr != nil {
				err = screenErr
			}
		}
		if err == nil && restoreErr != nil {
			err = fmt.Errorf("restore DNS selection terminal: %w", restoreErr)
		}
	}()
	// A short read timeout distinguishes a lone Escape from an arrow sequence.
	// Disabling signal keys lets Ctrl-C leave the picker through normal cleanup.
	if _, err := stty(ctx, input, "-icanon", "-echo", "-isig", "-ixon", "min", "0", "time", "1"); err != nil {
		return nil, fmt.Errorf("set DNS selection terminal mode: %w", err)
	}
	screen = true
	if _, err := io.WriteString(a.err, "\x1b[?1049h\x1b[?25l"); err != nil {
		return nil, err
	}
	return picker.chooseKeys(ctx, input, a.err, records, min(rows-10, 12), columns-1)
}

func (picker dnsRecordPicker) terminalRequired() error {
	if picker != dnsDeletePicker {
		return failf("Multiple DNS records match. Select one in an interactive terminal or specify --id or --content. For MX, use --priority with --content.")
	}
	return failf("DNS record selection requires an interactive terminal. Use an exact hostname and type with --content <value> --yes to target one record. Use --yes alone to delete every matching record.")
}

func (picker dnsRecordPicker) title() string {
	if picker == dnsCopyPicker {
		return "Select one DNS record to copy"
	}
	if picker == dnsUpdatePicker {
		return "Select one DNS record to update"
	}
	return "Select DNS records to delete"
}

// Render control characters and variable-width Unicode as one-line escapes.
// Keep the outer quotes out so this can also safely render metadata fields.
func dnsDeletionDisplayValue(value string) string {
	quoted := strconv.QuoteToASCII(value)
	return quoted[1 : len(quoted)-1]
}

func dnsDeletionRecordValue(record map[string]any) string {
	content, hasContent := record["content"].(string)
	data, _ := mapValue(record["data"])
	recordType := strings.ToUpper(stringValue(record["type"]))
	switch recordType {
	case "TXT":
		if hasContent {
			return strconv.QuoteToASCII(canonicalDNSRecordContent("TXT", content))
		}
	case "CAA":
		if fields, ok := dnsCAAFieldsFromRecord(record); ok {
			return fmt.Sprintf("%d %s %s", fields.flags, dnsDeletionDisplayValue(fields.tag), strconv.QuoteToASCII(fields.value))
		}
	case "SRV":
		priority := dnsRecordPriority(record, data)
		weight, port, target := stringValue(data["weight"]), stringValue(data["port"]), stringValue(data["target"])
		if priority != "" && weight != "" && port != "" && target != "" {
			return dnsDeletionDisplayValue(strings.Join([]string{priority, weight, port, target}, " "))
		}
		if priority != "" && len(strings.Fields(content)) == 3 {
			return dnsDeletionDisplayValue(priority + " " + content)
		}
	case "MX":
		if target, priority := dnsMXRecordContent(record, data); target != "" {
			if priority != "" {
				return dnsDeletionDisplayValue("priority=" + priority + " " + target)
			}
			return dnsDeletionDisplayValue(target)
		}
	case "URI":
		priority := dnsRecordPriority(record, data)
		if content == "" {
			target := stringValue(data["target"])
			if weight := stringValue(data["weight"]); weight != "" && target != "" {
				content = weight + " " + target
			}
		}
		if priority != "" && content != "" {
			return dnsDeletionDisplayValue("priority=" + priority + " " + content)
		}
	}
	if content != "" {
		return dnsDeletionDisplayValue(content)
	}
	if len(data) != 0 {
		return dnsDeletionDisplayValue(jsonString(data))
	}
	return "(content unavailable)"
}

func dnsDeletionRecordOwner(record map[string]any) string {
	return dnsDeletionDisplayValue(stringValue(record["type"]) + " " + stringValue(record["name"]))
}

func dnsDeletionRecordDetails(record map[string]any) string {
	line := dnsDeletionRecordOwner(record) + " -> " + dnsDeletionRecordValue(record)
	if id := stringValue(record["id"]); id != "" {
		line += "  id=" + dnsDeletionDisplayValue(id)
	}
	line += dnsDeletionDisplayValue(fmt.Sprintf("  proxied=%s  ttl=%s", stringValue(record["proxied"]), stringValue(record["ttl"])))
	return line + dnsPickerMetadata(record)
}

func dnsPickerMetadata(record map[string]any) string {
	var line string
	if comment := stringValue(record["comment"]); comment != "" {
		line += "  comment=" + dnsDeletionDisplayValue(comment)
	}
	if tags := dnsTags(record); tags != "" {
		line += "  tags=" + dnsDeletionDisplayValue(tags)
	}
	return line
}

func dnsDeletionClip(value string, width int) string {
	if len(value) <= width {
		return value
	}
	return value[:width-3] + "..."
}

func (picker dnsRecordPicker) chooseKeys(ctx context.Context, input io.Reader, output io.Writer, records []map[string]any, height, width int) ([]int, error) {
	marked := make([]bool, len(records))
	cursor, first, selected, offset := 0, 0, 0, 0
	status := ""
	for {
		record := records[cursor]
		value := dnsDeletionRecordValue(record) + "  |  " + dnsDeletionRecordOwner(record)
		recordID := dnsDeletionDisplayValue(stringValue(record["id"]))
		var metadata string
		if picker != dnsDeletePicker {
			metadata = dnsPickerMetadata(record)
			value += metadata + "  id=" + recordID
		}
		pageWidth := width - len("Value  ")
		pages := (len(value) + pageWidth - 1) / pageWidth
		var frame strings.Builder
		fmt.Fprintf(&frame, "\x1b[H\x1b[J%s\n", picker.title())
		if picker != dnsDeletePicker {
			fmt.Fprintf(&frame, "Record %d of %d\n\n", cursor+1, len(records))
		} else {
			fmt.Fprintf(&frame, "%d selected · %d total\n\n", selected, len(records))
		}
		for index := first; index < min(first+height, len(records)); index++ {
			mark := ""
			if picker == dnsDeletePicker {
				mark = "[ ] "
				if marked[index] {
					mark = "[x] "
				}
			}
			record := records[index]
			row := dnsDeletionClip(fmt.Sprintf("  %s%d  %s -> %s", mark, index+1, dnsDeletionRecordOwner(record), dnsDeletionRecordValue(record)), width)
			if index == cursor {
				fmt.Fprintf(&frame, "\x1b[7m>%s\x1b[0m\n", row[1:])
			} else {
				fmt.Fprintln(&frame, row)
			}
		}
		fmt.Fprintf(&frame, "\nValue  %s\n", value[offset:min(offset+pageWidth, len(value))])
		fmt.Fprintln(&frame, dnsDeletionClip(fmt.Sprintf("Text %d/%d  |  record %s", offset/pageWidth+1, pages, recordID), width))
		if picker != dnsDeletePicker {
			fmt.Fprintln(&frame, dnsDeletionClip(strings.TrimSpace(metadata), width))
			fmt.Fprintln(&frame, "↑/↓ move  Enter select  Esc cancel")
		} else {
			fmt.Fprintln(&frame, "↑/↓ move  Space toggle")
			fmt.Fprintln(&frame, "Enter review  Esc cancel")
		}
		if status != "" {
			fmt.Fprintln(&frame, status)
		} else if pages > 1 {
			fmt.Fprintln(&frame, "←/→ scroll record details")
		}
		if _, err := io.WriteString(output, frame.String()); err != nil {
			return nil, err
		}

		var key byte
		for key == 0 && ctx.Err() == nil {
			var err error
			key, err = readDNSSelectionKey(input)
			if err != nil {
				return nil, fmt.Errorf("read DNS selection: %w", err)
			}
		}
		if ctx.Err() != nil {
			return nil, plainExitf(1, "Cancelled.")
		}
		status = ""
		previous := cursor
		switch key {
		case 'k':
			cursor = max(0, cursor-1)
		case 'j':
			cursor = min(len(records)-1, cursor+1)
		case 'h':
			offset = max(0, offset-pageWidth)
		case 'l':
			offset = min((pages-1)*pageWidth, offset+pageWidth)
		case ' ':
			if picker != dnsDeletePicker {
				continue
			}
			marked[cursor] = !marked[cursor]
			if marked[cursor] {
				selected++
			} else {
				selected--
			}
		case '\r', '\n':
			if picker != dnsDeletePicker {
				return []int{cursor}, nil
			}
			if selected == 0 {
				status = "Select at least one DNS record."
				continue
			}
			chosen := make([]int, 0, selected)
			for index := range records {
				if marked[index] {
					chosen = append(chosen, index)
				}
			}
			return chosen, nil
		case '\x1b', '\x03', '\x04':
			return nil, plainExitf(1, "Cancelled.")
		}
		if cursor != previous {
			first = min(cursor, max(first, cursor-height+1))
			offset = 0
		}
	}
}

func readDNSSelectionKey(input io.Reader) (byte, error) {
	readByte := func() (byte, error) {
		var key [1]byte
		count, err := input.Read(key[:])
		if count != 0 {
			return key[0], nil
		}
		if errors.Is(err, io.EOF) {
			// A timed read with VMIN=0 returns zero bytes on an idle TTY.
			err = nil
		}
		return 0, err
	}
	key, err := readByte()
	if key != '\x1b' || err != nil {
		return key, err
	}
	prefix, err := readByte()
	if err != nil || (prefix != '[' && prefix != 'O') {
		return key, err
	}
	for range 16 {
		next, err := readByte()
		if err != nil || next == 0 {
			return 0, err
		}
		switch next {
		case 'A':
			return 'k', nil
		case 'B':
			return 'j', nil
		case 'C':
			return 'l', nil
		case 'D':
			return 'h', nil
		}
		if next >= '@' && next <= '~' {
			break
		}
	}
	return 0, nil
}

func (picker dnsRecordPicker) chooseNumbers(input io.Reader, output io.Writer, records []map[string]any) ([]int, error) {
	var prompt strings.Builder
	fmt.Fprintln(&prompt, picker.title())
	for index, record := range records {
		fmt.Fprintf(&prompt, "  %d. %s\n", index+1, dnsDeletionRecordDetails(record))
	}
	if picker != dnsDeletePicker {
		fmt.Fprint(&prompt, "Record number (Enter cancels): ")
	} else {
		fmt.Fprint(&prompt, "Record numbers separated by spaces or commas (Enter cancels): ")
	}
	if _, err := io.WriteString(output, prompt.String()); err != nil {
		return nil, err
	}

	// Read exactly one line so the subsequent deletion confirmation still
	// owns any input after the selection.
	var line strings.Builder
	var character [1]byte
	for {
		if _, err := io.ReadFull(input, character[:]); err != nil {
			return nil, fmt.Errorf("read DNS selection: %w", err)
		}
		if character[0] == '\n' {
			break
		}
		line.WriteByte(character[0])
	}
	numbers := strings.FieldsFunc(line.String(), func(character rune) bool {
		return character == ',' || character == ' ' || character == '\t' || character == '\r'
	})
	if len(numbers) == 0 {
		return nil, plainExitf(1, "Cancelled.")
	}
	if picker != dnsDeletePicker {
		index, err := strconv.Atoi(strings.TrimSpace(line.String()))
		if err != nil || index < 1 || index > len(records) {
			return nil, failf("Select exactly one DNS record. Enter a number from 1 to %d.", len(records))
		}
		return []int{index - 1}, nil
	}
	marked := make([]bool, len(records))
	for _, number := range numbers {
		index, err := strconv.Atoi(number)
		if err != nil || index < 1 || index > len(records) {
			return nil, failf("Invalid record number %q. Enter numbers from 1 to %d.", number, len(records))
		}
		marked[index-1] = true
	}
	chosen := make([]int, 0, len(numbers))
	for index := range records {
		if marked[index] {
			chosen = append(chosen, index)
		}
	}
	return chosen, nil
}
