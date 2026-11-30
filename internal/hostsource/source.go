// Package hostsource reads a machine's native journal in bounded batches.
// Its opaque checkpoint must be committed in the same transaction as the
// corresponding records. Event fields are untrusted until the store sanitizes them.
package hostsource

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/event"
)

const (
	batchLimit      = 256
	lineLimit       = 128 << 10
	checkpointLimit = 4096
	startupLookback = time.Minute
)

type Status struct{ ID, Name, State, Detail string }
type Record struct {
	ID    string
	Event event.Event
}
type Batch struct {
	Records    []Record
	Checkpoint string
	Skipped    int
	Gap, More  bool
}

// ID is the stable store and event source name on the current platform.
func ID() string { return sourceID(runtime.GOOS) }
func sourceID(goos string) string {
	switch goos {
	case "darwin":
		return "macos"
	case "linux":
		return "journal"
	default:
		return ""
	}
}

type position struct {
	Version int    `json:"v"`
	Source  string `json:"source"`
	// Unix holds the fallback time for a lost journal cursor, or the beginning
	// of the next whole second of the unified log query.
	Unix  int64  `json:"unix"`
	After string `json:"after,omitempty"`
}

func (p position) encode() string {
	b, _ := json.Marshal(p)
	return string(b)
}

func positionFor(id, checkpoint string, now time.Time) (position, error) {
	if checkpoint == "" {
		return position{Version: 1, Source: id, Unix: now.Add(-startupLookback).Unix()}, nil
	}
	var p position
	if len(checkpoint) > checkpointLimit || json.Unmarshal([]byte(checkpoint), &p) != nil || p.Version != 1 || p.Source != id || p.Unix < 0 || p.Unix > 253402300799 || len(p.After) > 2048 || strings.ContainsAny(p.After, "\r\n\x00") {
		return p, errors.New("invalid native telemetry checkpoint")
	}
	return p, nil
}

func digest(s string) string { sum := sha256.Sum256([]byte(s)); return hex.EncodeToString(sum[:]) }

type lineFunc func(line []byte, oversized bool) (stop bool, err error)
type streamFunc func(context.Context, string, []string, lineFunc) (string, error)
type adapter struct {
	id, bin string
	stream  streamFunc
	now     func() time.Time
}

func native() adapter {
	a := adapter{id: ID(), stream: commandLines, now: time.Now}
	switch a.id {
	case "macos":
		a.bin = "/usr/bin/log"
	case "journal":
		for _, name := range []string{"/usr/bin/journalctl", "/bin/journalctl"} {
			if executable(name) {
				a.bin = name
				break
			}
		}
	}
	return a
}

func executable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0
}

// Discover probes the same system log the agent will read. It never requests
// elevation, starts an OS service or changes a machine's log configuration.
func Discover(ctx context.Context) Status { return native().discover(ctx) }
func (a adapter) discover(ctx context.Context) Status {
	status := Status{ID: a.id, State: "unavailable"}
	var args []string
	switch a.id {
	case "journal":
		status.Name = "Linux system journal"
		status.Detail = "Install on a systemd host with journalctl available."
		args = []string{"--system", "--no-pager", "--lines=1", "--output=json", "--output-fields=_BOOT_ID"}
	case "macos":
		status.Name = "macOS unified log"
		status.Detail = "The system log reader is unavailable."
		args = []string{"show", "--last", "1s", "--style", "ndjson", "--predicate", macPredicate}
	default:
		status.Name = "Native telemetry"
		status.Detail = "Native monitoring supports Linux with systemd and macOS."
		return status
	}
	if a.bin == "" {
		return status
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	haveRecord := false
	stderr, err := a.stream(ctx, a.bin, args, func(line []byte, oversize bool) (bool, error) {
		if len(line) > 0 && line[0] == '{' {
			haveRecord = true
		}
		return false, nil
	})
	if err != nil || denied(stderr) {
		status.Detail = "Native log reader could not open this source. Check that the service account can read the system log."
		if denied(stderr) {
			status.State = "limited"
			status.Detail = permissionHint(a.id)
		}
		if ctx.Err() != nil {
			status.Detail = "Native telemetry discovery did not finish before cancellation or timeout."
		}
		return status
	}
	if a.id == "journal" && (!haveRecord || journalLimited(stderr)) {
		status.State = "limited"
		status.Detail = "No system records confirmed, or only part of the journal is visible. Check journald and service-account journal access."
		return status
	}
	status.State = "ready"
	status.Detail = "Reads system journal records visible to the agent, including SSH, sudo and system services."
	if a.id == "macos" {
		status.Detail = "Reads retained authentication, login, authorization, privacy and selected kernel logs. macOS can redact private fields."
	}
	return status
}

// Read fetches records after checkpoint, or the past minute on first use.
// More signals available backlog. An error leaves the prior checkpoint valid.
func Read(ctx context.Context, checkpoint string) (Batch, error) {
	return native().read(ctx, checkpoint)
}
func (a adapter) read(ctx context.Context, checkpoint string) (Batch, error) {
	if err := ctx.Err(); err != nil {
		return Batch{}, err
	}
	if a.bin == "" {
		return Batch{}, errors.New("native telemetry reader is unavailable on this platform")
	}
	now := a.now()
	p, err := positionFor(a.id, checkpoint, now)
	if err != nil {
		return Batch{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	switch a.id {
	case "journal":
		return a.journal(ctx, p, now)
	case "macos":
		return a.macos(ctx, p, now)
	default:
		return Batch{}, errors.New("unsupported native telemetry source")
	}
}

func denied(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "permission denied") || strings.Contains(s, "operation not permitted") || strings.Contains(s, "insufficient permissions") || strings.Contains(s, "must be root")
}
func journalLimited(stderr string) bool {
	return strings.Contains(strings.ToLower(stderr), "not seeing messages")
}
func permissionHint(id string) string {
	if id == "journal" {
		return "The agent cannot read the full system journal. Grant read access to the service account, for example through the systemd-journal group."
	}
	return "The agent's unified-log access is restricted by macOS. Check the service account and its approved permissions."
}
func commandError(ctx context.Context, id, stderr string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if denied(stderr) {
		return errors.New(permissionHint(id))
	}
	// Command stderr can contain private records or cursor text. Keep it local.
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Errorf("native %s log query exited with status %d; inspect source access and availability", id, exit.ExitCode())
	}
	return fmt.Errorf("native %s log query failed; inspect source access and availability", id)
}

// Keep stderr bounded even for a native reader that reports a bad entry repeatedly.
type boundedError struct{ b bytes.Buffer }

func (b *boundedError) Write(p []byte) (int, error) {
	n := len(p)
	if room := 4096 - b.b.Len(); room > 0 {
		_, _ = b.b.Write(p[:min(room, n)])
	}
	return n, nil
}

func commandLines(ctx context.Context, bin string, args []string, visit lineFunc) (string, error) {
	child, stop := context.WithCancel(ctx)
	defer stop()
	cmd := exec.CommandContext(child, bin, args...)
	cmd.Env = []string{"LC_ALL=C", "LANG=C", "TZ=UTC", "PATH=/usr/bin:/bin", "SYSTEMD_COLORS=0"}
	cmd.WaitDelay = time.Second
	var ferr boundedError
	cmd.Stderr = &ferr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err = cmd.Start(); err != nil {
		return "", err
	}
	r := bufio.NewReaderSize(out, lineLimit)
	stopped := false
	for {
		line, readErr := r.ReadSlice('\n')
		oversized := errors.Is(readErr, bufio.ErrBufferFull)
		if oversized {
			for errors.Is(readErr, bufio.ErrBufferFull) {
				_, readErr = r.ReadSlice('\n')
			}
			line = nil
		}
		if len(line) > 0 || oversized {
			stopped, err = visit(bytes.TrimSpace(line), oversized)
			if stopped || err != nil {
				stop()
				break
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				err = readErr
			}
			break
		}
	}
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return ferr.b.String(), ctx.Err()
	}
	if err == nil && !stopped {
		err = waitErr
	}
	return ferr.b.String(), err
}
