package block

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Nginx blocks with a file of "deny" lines that nginx includes. Reload is the command that makes nginx read it
// again; it comes from the person who starts Omamori, and nothing from a log is ever put into it.
type Nginx struct {
	File   string
	Reload string
}

const nginxHead = "# Written by Omamori. Changes made by hand are lost.\n"

func (nginx Nginx) Block(ctx context.Context, client netip.Prefix) (string, error) {
	return "", nginx.edit(ctx, client, true)
}

func (nginx Nginx) Unblock(ctx context.Context, client netip.Prefix, _ string) error {
	return nginx.edit(ctx, client, false)
}

// Prepare makes the file when it is not there, because nginx does not start without a file that it includes.
func (nginx Nginx) Prepare() error {
	if _, err := os.Stat(nginx.File); !errors.Is(err, os.ErrNotExist) {
		return err
	}

	return replace(nginx.File, []byte(nginxHead), 0o644)
}

func (nginx Nginx) edit(ctx context.Context, client netip.Prefix, add bool) error {
	raw, err := os.ReadFile(nginx.File)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(raw) > 0 && !strings.HasPrefix(string(raw), nginxHead) {
		return fmt.Errorf("%s was not written by Omamori, so it is left alone", filepath.Base(nginx.File))
	}
	line := "deny " + Name(client) + ";"
	var lines []string
	for _, old := range strings.Split(strings.TrimPrefix(string(raw), nginxHead), "\n") {
		if old != "" && old != line {
			lines = append(lines, old)
		}
	}
	if add {
		lines = append(lines, line)
	}
	slices.Sort(lines)
	content := nginxHead
	if len(lines) > 0 {
		content += strings.Join(lines, "\n") + "\n"
	}
	if err := replace(nginx.File, []byte(content), 0o644); err != nil {
		return err
	}
	if nginx.Reload == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "sh", "-c", nginx.Reload).CombinedOutput(); err != nil {
		return fmt.Errorf("the reload command failed: %w: %.200s", err, out)
	}

	return nil
}
