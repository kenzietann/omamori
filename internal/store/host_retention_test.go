package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func syspolicyRecord(id string, at time.Time, message string) HostRecord {
	return HostRecord{Event: Event{ID: id, Time: at, Source: "macos", Ref: "unified:" + id,
		Fields: map[string]string{"collector": "unified-log", "process": "syspolicyd", "product": "macos", "log_level": "Error", "message": message, "pid": "10"}}}
}

func TestHostRetentionGroupsExactRepeatsAndPreservesRuleEvidence(t *testing.T) {
	ctx := t.Context()
	cfg := Config{DSN: filepath.Join(t.TempDir(), "host.sqlite")}
	db, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { db.Close() }()
	at := time.Now().UTC().Truncate(HostRepeatWindow)
	s := HostState{RunID: HostRunID("fixture", "macos"), Host: "fixture", Source: "macos", Updated: at}
	s, err = db.CommitHost(ctx, s, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := DefaultHostRetention()
	p.Enabled = true
	p, err = db.SetHostRetention(ctx, s.RunID, p)
	if err != nil {
		t.Fatal(err)
	}
	match := func(id string, delta time.Duration) HostRecord {
		return syspolicyRecord(id, at.Add(delta), quarantineDiagnostic)
	}
	s, err = db.CommitHost(ctx, s, []HostRecord{match("sample", time.Second), match("repeat", 2*time.Second)}, nil)
	if err != nil || s.Events != 1 || s.Retention.GroupedRepeats != 1 || s.Retention.Revision != p.Revision {
		t.Fatal(s, err)
	}
	db.Close()
	db, err = Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	candidate := match("candidate", 4*time.Second)
	candidate.Candidate = true
	linked := match("linked", 5*time.Second)
	alert := Alert{ID: "nativeRule", Rule: "fixture", Title: "Checked rule input", Level: "high", Time: at, First: at, Last: at, Count: 2, EventIDs: []string{"candidate", "linked"}}
	changedPID := match("pid", 6*time.Second)
	changedPID.Event.Fields["pid"] = "11"
	s.Updated = at.Add(time.Minute)
	records := []HostRecord{
		match("late", 500*time.Millisecond), candidate, linked, changedPID, match("nextBucket", HostRepeatWindow),
		syspolicyRecord("variant", at.Add(7*time.Second), "Unable to initialize qtn_proc: 14"),
	}
	s, err = db.CommitHost(ctx, s, records, []Alert{alert})
	if err != nil || s.Events != 6 || s.Retention.GroupedRepeats != 2 || s.Alerts != 1 {
		t.Fatal(s, err)
	}
	groups, err := db.RecentHostRepeats(ctx, s.RunID)
	if err != nil || len(groups) != 1 || groups[0].Occurrences != 3 || groups[0].EventID != "sample" ||
		!groups[0].First.Equal(at.Add(500*time.Millisecond)) || !groups[0].Last.Equal(at.Add(2*time.Second)) {
		t.Fatal(groups, err)
	}
	for _, id := range alert.EventIDs {
		if _, err = db.GetEvent(ctx, s.RunID, id); err != nil {
			t.Fatal(id, err)
		}
	}
	if got, err := db.AIQueueDepth(ctx, s.RunID, 0); err != nil || got != 6 {
		t.Fatal(got, err)
	}
	if _, err = db.SetHostRetention(ctx, s.RunID, DefaultHostRetention()); !errors.Is(err, ErrConflict) {
		t.Fatal("stale policy changed the current revision", err)
	}
	p.Enabled = false
	if _, err = db.SetHostRetention(ctx, s.RunID, p); err != nil {
		t.Fatal(err)
	}
	s, err = db.CommitHost(ctx, s, []HostRecord{match("ungrouped", 3*time.Second)}, nil)
	if err != nil || s.Events != 7 || s.Retention.GroupedRepeats != 2 {
		t.Fatal(s, err)
	}
}

func TestAutomaticReclaimPrioritizesDiagnosticsAndKeepsAlertsAndRuleContext(t *testing.T) {
	ctx := t.Context()
	db, err := Open(ctx, Config{DSN: filepath.Join(t.TempDir(), "capacity.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	old := now.Add(-2 * time.Hour)
	pinned := syspolicyRecord("pinned", now.Add(-48*time.Hour), quarantineDiagnostic)
	candidate := syspolicyRecord("recentRuleInput", old, quarantineDiagnostic)
	candidate.Candidate = true
	alert := Alert{ID: "nativeAlert", Rule: "rule", Title: "Event with case evidence", Level: "medium", Time: pinned.Event.Time, First: pinned.Event.Time, Last: pinned.Event.Time, Count: 1, EventIDs: []string{pinned.Event.ID}}
	records := []HostRecord{pinned, candidate,
		syspolicyRecord("known", old, migDiagnostic),
		syspolicyRecord("different", old, "dispatch_mig_server returned 2"),
		syspolicyRecord("new", now.Add(-2*time.Minute), migDiagnostic),
	}
	id := HostRunID("fixture", "macos")
	s, err := db.CommitHost(ctx, HostState{RunID: id, Host: "fixture", Source: "macos", Updated: now, Cursor: "checkpoint"}, records, []Alert{alert})
	if err != nil {
		t.Fatal(err)
	}
	c, err := db.CreateCase(ctx, CaseInput{Title: "Keep correlated evidence"})
	if err != nil {
		t.Fatal(err)
	}
	if err = db.AddCaseAlert(ctx, c.ID, id, alert.ID); err != nil {
		t.Fatal(err)
	}
	f := HostReclaimFilter{Before: now.Add(-time.Hour), KeepRuleInputsSince: now.Add(-26 * time.Hour), OldMacDiagnostics: true}
	p := DefaultHostRetention()
	p.Enabled = true
	p, err = db.SetHostRetention(ctx, id, p)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := db.PreviewHostReclaim(ctx, id, f); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n, err := db.ReclaimHostPage(ctx, id, p.Revision, f, now); err != nil || n.Removed != 1 {
		t.Fatal(n, err)
	}
	if _, err = db.GetEvent(ctx, id, "different"); err != nil {
		t.Fatal("other syspolicyd diagnostics are outside the priority tier", err)
	}
	f.OldMacDiagnostics = false
	if n, err := db.ReclaimHostPage(ctx, id, p.Revision, f, now); err != nil || n.Removed != 1 {
		t.Fatal(n, err)
	}
	if _, err = db.CommitHost(ctx, s, nil, nil); !errors.Is(err, ErrConflict) {
		t.Fatal("a collector using the old history version committed", err)
	}
	for _, idEvent := range []string{"pinned", "recentRuleInput", "new"} {
		if _, err = db.GetEvent(ctx, id, idEvent); err != nil {
			t.Fatal(idEvent, err)
		}
	}
	caseTimeline, err := db.Timeline(ctx, Query{CaseID: c.ID})
	if err != nil || len(caseTimeline) != 2 {
		t.Fatal(caseTimeline, err)
	}
	s, err = db.HostState(ctx, id)
	if err != nil || s.Cursor != "checkpoint" || s.Events != 5 || s.Retention.ReclaimedEvents != 2 || s.Retention.ReclaimedDiagnostics != 1 {
		t.Fatal(s, err)
	}
	run, err := db.GetRun(ctx, id)
	if err != nil || run.EventCount != 3 || run.AlertCount != 1 {
		t.Fatal(run, err)
	}
	p.Enabled = false
	if _, err = db.SetHostRetention(ctx, id, p); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ReclaimHostPage(ctx, id, p.Revision, f, now); !errors.Is(err, ErrConflict) {
		t.Fatal("retention after disabling policy", err)
	}
}

func TestHostReclaimResumesAcrossTimestampTies(t *testing.T) {
	ctx := t.Context()
	db, err := Open(ctx, Config{DSN: filepath.Join(t.TempDir(), "resume.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	old := now.Add(-3 * time.Hour)
	id := HostRunID("fixture", "macos")
	records := make([]HostRecord, 0, HostReclaimPageSize+2)
	for i := range HostReclaimPageSize + 2 {
		records = append(records, syspolicyRecord(fmt.Sprintf("e%04d", i), old, migDiagnostic))
	}
	if _, err = db.CommitHost(ctx, HostState{RunID: id, Host: "fixture", Source: "macos", Updated: now}, records, nil); err != nil {
		t.Fatal(err)
	}
	p := DefaultHostRetention()
	p.Enabled = true
	p, err = db.SetHostRetention(ctx, id, p)
	if err != nil {
		t.Fatal(err)
	}
	filter := HostReclaimFilter{Before: now.Add(-time.Hour), KeepRuleInputsSince: now.Add(-26 * time.Hour), OldMacDiagnostics: true}
	first, err := db.ReclaimHostPage(ctx, id, p.Revision, filter, now)
	if err != nil || first.Removed != HostReclaimPageSize || first.Last.Time != old.UnixNano() || first.Last.EventID != "e0511" {
		t.Fatal(first, err)
	}
	filter.After = first.Last
	rest, err := db.ReclaimHostPage(ctx, id, p.Revision, filter, now)
	if err != nil || rest.Removed != 2 || rest.Last.EventID != "e0513" {
		t.Fatal(rest, err)
	}
}
