package hostsiem

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/event"
	"github.com/kenzietann/omamori/internal/hostsource"
	"github.com/kenzietann/omamori/internal/rules"
	"github.com/kenzietann/omamori/internal/store"
)

func login(n int, outcome string, at time.Time) hostsource.Record {
	return hostsource.Record{ID: fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprint(n)))), Event: event.Event{Source: "journal", Time: at, Ref: fmt.Sprintf("journal:cursor-%d", n), Fields: map[string]string{"service": "sshd", "product": "linux", "action": "login", "outcome": outcome, "user": "demo", "src_ip": "192.0.2.5"}}}
}

func TestContinuousOnsetsAcrossRestartKeepExactEvidence(t *testing.T) {
	cfg := store.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "live.sqlite")}
	ctx := t.Context()
	db, err := store.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.NativeHost("journal")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	state := store.HostState{RunID: store.HostRunID("server", "journal"), Host: "server", Source: "journal", State: "ready", Updated: at}
	var all []hostsource.Record
	for n := 0; n < 12; n++ {
		outcome := "failure"
		if n == 10 {
			outcome = "success"
		}
		all = append(all, login(n, outcome, at))
	}
	state, err = process(ctx, db, set, state, hostsource.Batch{Records: all[:7], Checkpoint: "p1", Skipped: 1})
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = store.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	state, err = db.HostState(ctx, state.RunID)
	if err != nil || state.Cursor != "p1" {
		t.Fatal(state, err)
	}
	state.Updated = at.Add(time.Minute)
	state, err = process(ctx, db, set, state, hostsource.Batch{Records: all[6:], Checkpoint: "p2", Gap: true})
	if err != nil {
		t.Fatal(err)
	}
	if state.Events != 12 || state.Gaps != 1 || state.Duplicates != 1 || state.Skipped != 1 {
		t.Fatalf("bad counters %+v", state)
	}
	hits, err := db.SearchAlerts(ctx, store.Query{RunID: state.RunID, Rule: "ssh_brute_force_success"})
	if err != nil || len(hits) != 1 || hits[0].Count != 11 || len(hits[0].EventIDs) != 11 {
		t.Fatal(hits, err)
	}
	for _, id := range hits[0].EventIDs {
		ev, err := db.GetEvent(ctx, state.RunID, id)
		if err != nil || ev.Ref == "journal:cursor-11" {
			t.Fatal(ev, err)
		}
	}
	c, err := db.CreateCase(ctx, store.CaseInput{Title: "Native test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AddCaseAlert(ctx, c.ID, state.RunID, hits[0].ID); err != nil {
		t.Fatal(err)
	}
	timeline, err := db.Timeline(ctx, store.Query{CaseID: c.ID})
	if err != nil || len(timeline) != 12 {
		t.Fatal(len(timeline), err)
	}
	again, err := process(ctx, db, set, state, hostsource.Batch{Records: all, Checkpoint: "p2"})
	if err != nil || again.Events != state.Events || again.Alerts != state.Alerts || again.Duplicates != 13 {
		t.Fatal(again, err)
	}
	if _, err := process(ctx, db, set, state, hostsource.Batch{Checkpoint: "stale"}); !errors.Is(err, store.ErrConflict) {
		t.Fatal("stale checkpoint advanced", err)
	}
}

func TestBadEvidenceRollsBackCheckpointAndMissingLink(t *testing.T) {
	cfg := store.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "native.sqlite")}
	db, err := store.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	s := store.HostState{RunID: store.HostRunID("test", "macos"), Host: "test", Source: "macos", Updated: now, Cursor: "before"}
	s, err = db.CommitHost(t.Context(), s, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Cursor = "after"
	_, err = db.CommitHost(t.Context(), s, []store.HostRecord{{Event: store.Event{ID: "e1", Source: "macos", Time: now, Ref: "log:1"}}}, []store.Alert{{ID: "a1", Time: now, First: now, Last: now, Count: 1, Rule: "fixture", Level: "high", EventIDs: []string{"missing"}}})
	if err == nil {
		t.Fatal("invalid evidence accepted")
	}
	got, err := db.HostState(t.Context(), s.RunID)
	if err != nil || got.Cursor != "before" || got.Events != 0 {
		t.Fatal(got, err)
	}
	events, err := db.SearchEvents(t.Context(), store.Query{RunID: s.RunID})
	if err != nil || len(events) != 0 {
		t.Fatal(events, err)
	}
}
func TestCancellationAndSourceIdentity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := process(ctx, nil, rules.Set{}, store.HostState{}, hostsource.Batch{Records: []hostsource.Record{{ID: strings.Repeat("a", 64)}}})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestLateEarlierFailureKeepsOneAlertForTheSameThresholdBurst(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(ctx, store.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "late.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	set, err := rules.NativeHost("journal")
	if err != nil {
		t.Fatal(err)
	}
	st := store.HostState{RunID: store.HostRunID("late", "journal"), Host: "late", Source: "journal", Updated: now}
	var batch hostsource.Batch
	for i := 1; i <= 10; i++ {
		batch.Records = append(batch.Records, login(i, "failure", now.Add(time.Duration(i)*time.Second)))
	}
	st, err = process(ctx, db, set, st, batch)
	if err != nil {
		t.Fatal(err)
	}
	_, err = process(ctx, db, set, st, hostsource.Batch{Records: []hostsource.Record{login(0, "failure", now)}})
	if err != nil {
		t.Fatal(err)
	}
	q := store.Query{RunID: st.RunID, Rule: "ssh_brute_force", Limit: 60}
	hits, err := db.SearchAlerts(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 {
		t.Fatalf("one SSH burst produced %d alerts after late evidence", len(hits))
	}
}

func TestReplayAfterProfileActivationUsesOnlyNewEvidence(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(ctx, store.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "rules.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	base, err := rules.NativeHost("journal")
	if err != nil {
		t.Fatal(err)
	}
	state := store.HostState{RunID: store.HostRunID("host", "journal"), Host: "host", Source: "journal", Updated: now}
	old := login(1, "success", now)
	old.Event.Fields = map[string]string{"product": "linux", "service": "fixture-test", "action": "marked"}
	state, err = process(ctx, db, base, state, hostsource.Batch{Records: []hostsource.Record{old}})
	if err != nil {
		t.Fatal(err)
	}
	tests := []byte(`title: Fixture detection
name: fixture_detection
level: low
logsource: {product: linux}
detection:
  observed: {service: fixture-test, action: marked}
  condition: observed
tests:
  - {name: positive, events: [{product: linux, service: fixture-test, action: marked}], expect: {alerts: 1}}
  - {name: negative, events: [{product: linux, service: fixture-test, action: ordinary}], expect: {alerts: 0}}
`)
	r, err := rules.ReviewedNativeRule(tests)
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.NativeHost("journal", r)
	if err != nil {
		t.Fatal(err)
	}
	state, err = process(ctx, db, set, state, hostsource.Batch{Records: []hostsource.Record{old}})
	if err != nil || state.Alerts != 0 || state.Duplicates != 1 {
		t.Fatal(state, err)
	}
	newer := login(2, "success", now.Add(time.Second))
	newer.Event.Fields = old.Event.Fields
	state, err = process(ctx, db, set, state, hostsource.Batch{Records: []hostsource.Record{newer}})
	if err != nil || state.Alerts != 1 {
		t.Fatal(state, err)
	}
}

func TestLateFailureCompletesUnreportedHistoricalLoginSequence(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(ctx, store.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "historical.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	set, err := rules.NativeHost("journal")
	if err != nil {
		t.Fatal(err)
	}
	state := store.HostState{RunID: store.HostRunID("host", "journal"), Host: "host", Source: "journal", Updated: now}
	var records []hostsource.Record
	for i := 1; i <= 9; i++ {
		records = append(records, login(i, "failure", now.Add(time.Duration(i)*time.Second)))
	}
	records = append(records, login(30, "success", now.Add(30*time.Second)))
	state, err = process(ctx, db, set, state, hostsource.Batch{Records: records})
	if err != nil {
		t.Fatal(err)
	}
	_, err = process(ctx, db, set, state, hostsource.Batch{Records: []hostsource.Record{login(10, "failure", now.Add(10*time.Second))}})
	if err != nil {
		t.Fatal(err)
	}
	hits, err := db.SearchAlerts(ctx, store.Query{RunID: state.RunID, Rule: "ssh_brute_force_success"})
	if err != nil || len(hits) != 1 || hits[0].Count != 11 || !hits[0].Last.Equal(now.Add(30*time.Second)) {
		t.Fatal(hits, err)
	}
}
