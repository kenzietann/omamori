package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPruneNativeEvidenceProtectsCasesAndLiveAlerts(t *testing.T) {
	ctx := t.Context()
	db, err := Open(ctx, Config{DSN: filepath.Join(t.TempDir(), "cases.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cut := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	old := cut.Add(-time.Second)
	id := HostRunID("one", "journal")
	s := HostState{RunID: id, Source: "journal", Host: "one", Cursor: "durable", Updated: cut}
	ev := func(key string, dt time.Time) HostRecord {
		return HostRecord{Event: Event{ID: key, Time: dt, Source: "journal", Ref: "line", Fields: map[string]string{"user": "test"}}, Candidate: true}
	}
	records := []HostRecord{ev("pinned", old), ev("currentEvidence", old), ev("spanning", old), ev("justPinned", old), ev("expired", old), ev("boundary", cut)}
	nativeAlert := func(key, event string, dt, last time.Time) Alert {
		return Alert{ID: key, Title: "Fixture", Rule: "rule", Level: "high", Time: dt, First: dt, Last: last, Count: 1, EventIDs: []string{event}}
	}
	alerts := []Alert{nativeAlert("caseA", "pinned", old, old), nativeAlert("freshA", "currentEvidence", cut, cut), nativeAlert("spanA", "spanning", old, cut), nativeAlert("newCaseA", "justPinned", old, old), nativeAlert("expiredA", "expired", old, old)}
	s, err = db.CommitHost(ctx, s, records, alerts)
	if err != nil {
		t.Fatal(err)
	}
	c, err := db.CreateCase(ctx, CaseInput{Title: "retain evidence"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AddCaseAlert(ctx, c.ID, id, "caseA"); err != nil {
		t.Fatal(err)
	}
	other := HostState{RunID: HostRunID("two", "journal"), Host: "two", Source: "journal", Updated: cut}
	if _, err := db.CommitHost(ctx, other, []HostRecord{ev("expired", old)}, nil); err != nil {
		t.Fatal(err)
	}
	immutable, err := db.SaveRun(ctx, RunInput{ID: "immutable", Mode: "tool-review", Made: old, Events: []Event{ev("expired", old).Event}})
	if err != nil {
		t.Fatal(err)
	}

	preview, err := db.PruneHost(ctx, id, cut, false, nil)
	if err != nil || preview.EligibleAlerts != 2 || preview.EligibleEvents != 2 || preview.KeptCaseAlerts != 1 || preview.KeptLinkedEvents != 3 || preview.RemovedEvents != 0 {
		t.Fatal(preview, err)
	}
	if got, err := db.HostState(ctx, id); err != nil || got.Version != s.Version {
		t.Fatal("preview changed version", got, err)
	}
	added := false
	result, err := db.PruneHost(ctx, id, cut, true, func(p PruneSummary) {
		if !added {
			added = true
			if err := db.AddCaseAlert(ctx, c.ID, id, "newCaseA"); err != nil {
				t.Fatal(err)
			}
		}
	})
	if err != nil || result.EligibleAlerts != 2 || result.RemovedAlerts != 1 || result.RemovedEvents != 1 {
		t.Fatal(result, err)
	}
	for _, key := range []string{"pinned", "currentEvidence", "spanning", "justPinned", "boundary"} {
		if _, err := db.GetEvent(ctx, id, key); err != nil {
			t.Fatal(key, err)
		}
	}
	if _, err := db.GetEvent(ctx, id, "expired"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := db.GetAlert(ctx, id, "expiredA"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	for _, otherID := range []string{other.RunID, immutable.ID} {
		if _, err := db.GetEvent(ctx, otherID, "expired"); err != nil {
			t.Fatal(otherID, err)
		}
	}
	if _, err := db.PruneHost(ctx, immutable.ID, cut, true, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("non-native run accepted", err)
	}
	if _, err := db.CommitHost(ctx, s, nil, nil); !errors.Is(err, ErrConflict) {
		t.Fatal("stale collector committed", err)
	}
	s, err = db.HostState(ctx, id)
	if err != nil || s.Cursor != "durable" || s.Events != 6 || s.Alerts != 5 {
		t.Fatal(s, err)
	}
	if _, err = db.CommitHost(ctx, s, []HostRecord{ev("next", cut.Add(time.Minute))}, nil); err != nil {
		t.Fatal(err)
	}
	run, err := db.GetRun(ctx, id)
	if err != nil || run.EventCount != 6 || run.AlertCount != 4 {
		t.Fatal(run, err)
	}
	retry, err := db.PruneHost(ctx, id, cut, true, nil)
	if err != nil || retry.RemovedAlerts != 0 || retry.RemovedEvents != 0 {
		t.Fatal(retry, err)
	}
	for _, table := range []string{"omamori_event_fields", "omamori_host_candidates", "omamori_alert_events"} {
		var n int
		if err := db.sql.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE run_id=? AND event_id='expired'", id).Scan(&n); err != nil || n != 0 {
			t.Fatal(table, n, err)
		}
	}
	if stats, err := db.SQLiteUsedBytes(ctx); err != nil || stats <= 0 {
		t.Fatal(stats, err)
	}
}

func TestPruneInterruptionKeepsCommittedPagesAndCanResume(t *testing.T) {
	root := t.Context()
	db, err := Open(root, Config{DSN: filepath.Join(t.TempDir(), "page.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	id := HostRunID("host", "source")
	var records []HostRecord
	for i := 0; i < prunePageSize*2+1; i++ {
		records = append(records, HostRecord{Event: Event{ID: fmt.Sprintf("e%d", i), Time: now.Add(-time.Hour), Source: "test", Ref: "line"}})
	}
	if _, err := db.CommitHost(root, HostState{RunID: id, Host: "host", Source: "source", Updated: now, Cursor: "c"}, records, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(root)
	defer cancel()
	part, err := db.PruneHost(ctx, id, now, true, func(p PruneSummary) {
		if p.RemovedEvents > 0 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) || part.RemovedEvents != prunePageSize {
		t.Fatal(part, err)
	}
	result, err := db.PruneHost(root, id, now, true, nil)
	if err != nil || result.RemovedEvents != prunePageSize+1 {
		t.Fatal(result, err)
	}
	st, err := db.HostState(root, id)
	if err != nil || st.Cursor != "c" || st.Events != prunePageSize*2+1 {
		t.Fatal(st, err)
	}
}

func TestRetentionReleasesReusableSQLitePages(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capacity.sqlite")
	db, err := Open(t.Context(), Config{DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	id := HostRunID("capacity", "journal")
	var records []HostRecord
	for n := 0; n < 110; n++ {
		records = append(records, HostRecord{Event: Event{ID: fmt.Sprintf("evt%d", n), Time: now.Add(-time.Hour), Ref: "capacity:sample", Source: "journal", Fields: map[string]string{"message": strings.Repeat("example event ", 128)}}})
	}
	_, err = db.CommitHost(t.Context(), HostState{RunID: id, Host: "capacity", Source: "journal", Updated: now}, records, nil)
	if err != nil {
		t.Fatal(err)
	}
	before, err := db.SQLiteUsedBytes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	removed, err := db.PruneHost(t.Context(), id, now, true, nil)
	if err != nil || removed.RemovedEvents != 110 {
		t.Fatal(removed, err)
	}
	after, err := db.SQLiteUsedBytes(t.Context())
	if err != nil || after >= before {
		t.Fatalf("used pages did not fall after retention: %d -> %d (%v)", before, after, err)
	}
}
