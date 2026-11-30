package hostsource

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var fixedTime = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func fakeAdapter(id string, lines []string) adapter {
	return adapter{id: id, bin: "native-fixture", now: func() time.Time { return fixedTime }, stream: func(ctx context.Context, _ string, args []string, visit lineFunc) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		for _, line := range lines {
			stop, err := visit([]byte(line), false)
			if err != nil || stop {
				return "", err
			}
		}
		return "", nil
	}}
}

func journalFixture(cursor string, timeMicros int64, message any) string {
	row, _ := json.Marshal(map[string]any{"__CURSOR": cursor, "__REALTIME_TIMESTAMP": strconv.FormatInt(timeMicros, 10), "_HOSTNAME": "host-fixture", "_COMM": "sshd-session", "SYSLOG_IDENTIFIER": "untrusted-client-alias", "_PID": "123", "_SYSTEMD_UNIT": "ssh.service", "MESSAGE": message})
	return string(row)
}
func TestJournalNativeTimeConfirmedCursorAndSSHNormalization(t *testing.T) {
	at := fixedTime.Add(-time.Second)
	const accepted = "Accepted publickey for alice from 192.0.2.8 port 4222 ssh2"
	lines := []string{journalFixture("s=seq;i=1", at.UnixMicro(), accepted), journalFixture("s=seq;i=2", at.UnixMicro(), accepted), "-- cursor: s=seq;i=2"}
	a := fakeAdapter("journal", lines)
	first, err := a.read(t.Context(), "")
	if err != nil || len(first.Records) != 2 {
		t.Fatal(first, err)
	}
	one := first.Records[0]
	if one.ID == first.Records[1].ID || !one.Event.Time.Equal(at) || one.Event.Source != "journal" || one.Event.Ref != "journal:s=seq;i=1" {
		t.Fatal(one)
	}
	for k, v := range map[string]string{"service": "sshd", "host": "host-fixture", "unit": "ssh.service", "action": "login", "user": "alice", "src_ip": "192.0.2.8", "outcome": "success"} {
		if one.Event.Fields[k] != v {
			t.Fatal(k, one.Event.Fields)
		}
	}
	p, err := positionFor(a.id, first.Checkpoint, fixedTime)
	if err != nil || p.After != "s=seq;i=2" {
		t.Fatal(p, err)
	}
	next := fakeAdapter("journal", append(lines[1:2], journalFixture("s=seq;i=3", at.UnixMicro(), "Failed password for alice from 192.0.2.4 port 4222 ssh2")))
	nextRead := next.stream
	next.stream = func(ctx context.Context, bin string, args []string, visit lineFunc) (string, error) {
		if !slices.Contains(args, "--cursor=s=seq;i=2") || !slices.Contains(args, "--system") {
			t.Fatal(args)
		}
		return nextRead(ctx, bin, args, visit)
	}
	delta, err := next.read(t.Context(), first.Checkpoint)
	if err != nil || len(delta.Records) != 1 || delta.Records[0].Event.Fields["outcome"] != "failure" {
		t.Fatal(delta, err)
	}
}

func TestJournalReplacementGapSkipsAndCancellation(t *testing.T) {
	at := fixedTime.Add(-time.Minute)
	a := fakeAdapter("journal", []string{journalFixture("new", at.UnixMicro(), "ordinary")})
	old := position{Version: 1, Source: "journal", Unix: at.Unix(), After: "lost"}
	batch, err := a.read(t.Context(), old.encode())
	if err != nil || !batch.Gap || !batch.More || len(batch.Records) != 0 {
		t.Fatal(batch, err)
	}
	a = fakeAdapter("journal", []string{journalFixture("new", at.UnixMicro(), nil), "-- cursor: new"})
	batch, err = a.read(t.Context(), batch.Checkpoint)
	if err != nil || batch.Skipped != 1 || len(batch.Records) != 0 {
		t.Fatal(batch, err)
	}
	p, _ := positionFor("journal", batch.Checkpoint, fixedTime)
	if p.After != "new" {
		t.Fatal(p)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.read(ctx, batch.Checkpoint); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, bad := range []string{`{"v":1,"source":"macos"}`, `{"v":1,"source":"journal","unix":-50}`, "not json"} {
		if _, err := a.read(t.Context(), bad); err == nil {
			t.Fatal("accepted wrong checkpoint", bad)
		}
	}
}

func macFixture(at time.Time, tick int, message string) string {
	v, _ := json.Marshal(map[string]any{"timestamp": at.Format("2006-01-02 15:04:05.000000-0700"), "bootUUID": "fixture-boot", "eventMessage": message, "machTimestamp": tick, "traceID": 12, "threadID": 10, "processImagePath": "/usr/sbin/sshd", "processID": 45})
	return string(v)
}
func TestMacPagesInsideSameSecondAndRetainsRepeatedEntries(t *testing.T) {
	at := fixedTime.Add(-30 * time.Second)
	var rows []string
	for i := 0; i < batchLimit+2; i++ {
		rows = append(rows, macFixture(at, i/2, "Accepted publickey for alice from 192.0.2.1 port 2222 ssh2"))
	}
	rows = append(rows, `{"finished":true,"count":258}`)
	a := fakeAdapter("macos", rows)
	page, e := a.read(t.Context(), "")
	if e != nil || !page.More || len(page.Records) != batchLimit {
		t.Fatal(page.More, len(page.Records), e)
	}
	slices.Reverse(rows) // logd can reorder records within one timestamp
	a = fakeAdapter("macos", rows)
	next, e := a.read(t.Context(), page.Checkpoint)
	if e != nil || next.More || len(next.Records) != 2 || next.Skipped != 0 || next.Gap {
		t.Fatal(next, e)
	}
	seen := map[string]bool{}
	for _, r := range append(page.Records, next.Records...) {
		if seen[r.ID] || !r.Event.Time.Equal(at) || r.Event.Source != "macos" || r.Event.Fields["action"] != "login" {
			t.Fatal(r)
		}
		seen[r.ID] = true
	}
	repeat, e := a.read(t.Context(), next.Checkpoint)
	if e != nil || len(repeat.Records) != 0 || repeat.Checkpoint != next.Checkpoint {
		t.Fatal(repeat, e)
	}
	vanished := fakeAdapter("macos", []string{macFixture(at, 65535, "replacement")})
	replay, e := vanished.read(t.Context(), page.Checkpoint)
	if e != nil || !replay.More || !replay.Gap || len(replay.Records) != 0 {
		t.Fatal(replay, e)
	}
}
func TestMacUsesHalfOpenRangeAndBoundedRecovery(t *testing.T) {
	ctx := t.Context()
	start := fixedTime.Add(-macRecovery)
	a := fakeAdapter("macos", []string{macFixture(start, 1, "start"), macFixture(start.Add(macWindow), 2, "next")})
	b, e := a.read(ctx, position{Version: 1, Source: "macos", Unix: start.Add(-time.Hour).Unix()}.encode())
	if e != nil || !b.Gap || !b.More || len(b.Records) != 1 || b.Records[0].Event.Fields["message"] != "start" {
		t.Fatal(b, e)
	}
}
func TestDiscoverDistinguishesVisibleAndLimited(t *testing.T) {
	a := fakeAdapter("journal", []string{`{"_BOOT_ID":"id"}`})
	if s := a.discover(t.Context()); s.State != "ready" || s.ID != "journal" {
		t.Fatal(s)
	}
	a.stream = func(context.Context, string, []string, lineFunc) (string, error) {
		return "No journal files were opened due to insufficient permissions. secret-fixture", fmt.Errorf("exited with error")
	}
	if s := a.discover(t.Context()); s.State != "limited" || strings.Contains(s.Detail, "secret-fixture") {
		t.Fatal(s)
	}
	if _, err := a.read(t.Context(), ""); err == nil || strings.Contains(err.Error(), "secret-fixture") {
		t.Fatal(err)
	}
}
func TestNativeReaderCancellationOversizedAndEarlyStop(t *testing.T) {
	var oversize int
	_, err := commandLines(t.Context(), "/bin/sh", []string{"-c", `head -c 200000 /dev/zero; printf '\nnext\n'`}, func(line []byte, over bool) (bool, error) {
		if over {
			oversize++
			return false, nil
		}
		if !bytes.Equal(line, []byte("next")) {
			t.Fatal(string(line))
		}
		return true, nil
	})
	if err != nil || oversize != 1 {
		t.Fatal(oversize, err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer stop()
	if _, err = commandLines(ctx, "/bin/sleep", []string{"5"}, func([]byte, bool) (bool, error) { return false, nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}
func TestLiveSourceRead(t *testing.T) {
	if os.Getenv("OMAMORI_TEST_NATIVE_READ") != "1" {
		t.Skip("opt-in native log read")
	}
	s := Discover(t.Context())
	t.Logf("source=%s status=%s", s.ID, s.State)
	if s.State == "unavailable" {
		t.Fatal(s.Detail)
	}
	b, e := Read(t.Context(), "")
	if e != nil || b.Checkpoint == "" {
		t.Fatal(e)
	}
	seen := map[string]bool{}
	sshUser := os.Getenv("OMAMORI_TEST_NATIVE_SSH_USER")
	matched := false
	for i := 0; i < 4 || (sshUser != "" && !matched && i < 128); i++ {
		for _, r := range b.Records {
			if len(r.ID) != 64 || seen[r.ID] || r.Event.Time.IsZero() {
				t.Fatal("duplicate identity or invalid native row")
			}
			seen[r.ID] = true
			if r.Event.Fields["service"] == "sshd" && r.Event.Fields["action"] == "login" && r.Event.Fields["outcome"] == "success" && r.Event.Fields["user"] == sshUser && r.Event.Fields["src_ip"] != "" {
				matched = true
			}
		}
		if !b.More {
			break
		}
		b, e = Read(t.Context(), b.Checkpoint)
		if e != nil {
			t.Fatal(e)
		}
	}
	if sshUser != "" && !matched {
		t.Fatal("expected a successful native SSH login with account and source IP")
	}
	t.Logf("read %d distinct native records; requested SSH login verified=%t", len(seen), matched)
}

func TestMacReportedLossIsVisibleAtCheckpoint(t *testing.T) {
	a := fakeAdapter("macos", []string{`{"eventType":"lossEvent"}`, `{"finished":true}`})
	b, err := a.read(t.Context(), "")
	if err != nil || !b.Gap || len(b.Records) != 0 || b.Checkpoint == "" {
		t.Fatal(b, err)
	}
}

func TestMacCoincidentRowsKeepIdentitiesWhenNativeOrderChanges(t *testing.T) {
	at := fixedTime.Add(-time.Minute)
	first := macFixture(at, 123, "fixture A")
	second := macFixture(at, 123, "fixture B")
	a := fakeAdapter("macos", []string{first, second})
	b1, e := a.read(t.Context(), "")
	if e != nil || len(b1.Records) != 2 {
		t.Fatal(e)
	}
	a = fakeAdapter("macos", []string{second, first})
	b2, e := a.read(t.Context(), "")
	if e != nil || len(b2.Records) != 2 {
		t.Fatal(e)
	}
	if b1.Records[0].ID != b2.Records[0].ID || b1.Records[1].ID != b2.Records[1].ID || b1.Records[0].Event.Fields["message"] != b2.Records[0].Event.Fields["message"] {
		t.Fatal("order changed the identity of distinct evidence")
	}
}
