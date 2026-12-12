package app

import (
	"context"
	"fmt"
	"os"
	"strings"
)

func stty(ctx context.Context, terminal *os.File, args ...string) (string, error) {
	command := sanitizedCommandContext(ctx, "stty", args...)
	command.Stdin = terminal
	output, err := command.Output()
	return strings.TrimSpace(string(output)), err
}

// Query the output terminal, never stdin. A non-Unix host or missing stty
// uses the same conservative dimensions for the picker and the help screen.
func terminalDimensions(ctx context.Context, output *os.File) (int, int) {
	if size, err := stty(ctx, output, "size"); err == nil {
		var height, width int
		if count, _ := fmt.Sscan(size, &height, &width); count == 2 && height > 0 && width > 0 {
			return height, width
		}
	}
	return 24, 80
}
