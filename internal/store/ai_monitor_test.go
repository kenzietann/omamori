package store

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAIQueueUpgradeStartsAtNewIngestion(t *testing.T) {
	ctx := t.Context()
	cfg := Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "upgrade.sqlite")}
	db, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	s := HostState{RunID: HostRunID("fixture", "journal"), Host: "fixture", Source: "journal", Updated: now}
	ev := func(id string) HostRecord {
		return HostRecord{Event: Event{ID: id, Time: now, Source: "journal", Ref: "journal:" + id, Fields: map[string]string{"action": "login"}}}
	}
	s, err = db.CommitHost(ctx, s, []HostRecord{ev("old")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Recreate the state an earlier, already-collecting v3 binary left on disk.
	for _, q := range []string{"DROP TABLE omamori_ai_spend", "DROP TABLE omamori_workflow_queue", "DROP TABLE omamori_workflow_sources", "DROP TABLE omamori_ai_queue", "DROP TABLE omamori_ai_inbox", "DROP TABLE omamori_ai_state", "DELETE FROM omamori_schema WHERE version>=4"} {
		if _, err := db.sql.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	db, err = Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s.Updated = now.Add(time.Minute)
	s, err = db.CommitHost(ctx, s, []HostRecord{ev("new"), ev("old")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	state, err := db.AIState(ctx, s.RunID)
	if err != nil || state.Cursor != 1 {
		t.Fatal(state, err)
	}
	win, err := db.AIWindow(ctx, s.RunID, state.Cursor, time.Time{}, true)
	if err != nil || len(win.Records) != 1 || win.Records[0].Event.ID != "new" || win.Records[0].Ordinal != 2 {
		t.Fatal(win, err)
	}
	if _, err := db.GetEvent(ctx, s.RunID, "old"); err != nil {
		t.Fatal(err)
	}
}
func TestAIAndRuleDeliveryThresholdGroupingAndAcknowledgement(t *testing.T) {
	ctx := t.Context()
	db, err := Open(ctx, Config{DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	s := HostState{RunID: HostRunID("fixture", "journal"), Host: "fixture", Source: "journal", Updated: now}
	s, err = db.CommitHost(ctx, s, []HostRecord{{Event: Event{ID: "event", Time: now, Source: "journal", Ref: "journal:1"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := Alert{ID: "first", Time: now, First: now, Last: now, Count: 1, Rule: "test", Title: "Test", Level: "high", EventIDs: []string{"event"}}
	s, err = db.CommitHost(ctx, s, nil, []Alert{a})
	if err != nil {
		t.Fatal(err)
	}
	ids, level, err := db.ClaimNotices(ctx, s.RunID, "high", now)
	if err != nil || len(ids) != 1 || level != "high" {
		t.Fatal(ids, level, err)
	}
	if err := db.FinishNotices(ctx, s.RunID, ids, "desktop submitted"); err != nil {
		t.Fatal(err)
	}
	s.Updated = now.Add(time.Minute)
	next := a
	next.ID = "repeat"
	low := a
	low.ID, low.Level = "low", "low"
	other := a
	other.ID, other.Rule, other.Level = "critical", "independent", "critical"
	if _, err := db.CommitHost(ctx, s, nil, []Alert{next, low, other}); err != nil {
		t.Fatal(err)
	}
	ids, level, err = db.ClaimNotices(ctx, s.RunID, "medium", s.Updated)
	if err != nil || len(ids) != 1 || ids[0] != "critical" || level != "critical" {
		t.Fatal(ids, level, err)
	}
	rows, n, err := db.AIInbox(ctx, s.RunID, 25, 0)
	if err != nil || n != 4 {
		t.Fatal(rows, n, err)
	}
	for _, r := range rows {
		if r.Alert.ID == "repeat" && !strings.HasPrefix(r.Delivery, "grouped") {
			t.Fatal(r)
		}
	}
	if err := db.RecoverNotices(ctx, s.RunID); err != nil {
		t.Fatal(err)
	}
	recovered, _, err := db.AIInbox(ctx, s.RunID, 25, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recovered {
		if r.Alert.ID == "critical" && r.Delivery != "submission unconfirmed after restart" {
			t.Fatal(r.Delivery)
		}
	}
	// A higher severity on the same actor and rule is a new notification.
	stored, err := db.HostState(ctx, s.RunID)
	if err != nil {
		t.Fatal(err)
	}
	stored.Updated = s.Updated.Add(time.Minute)
	raised := a
	raised.ID, raised.Level = "escalated", "critical"
	if _, err := db.CommitHost(ctx, stored, nil, []Alert{raised}); err != nil {
		t.Fatal(err)
	}
	escalation, sev, err := db.ClaimNotices(ctx, s.RunID, "medium", stored.Updated)
	if err != nil || len(escalation) != 1 || escalation[0] != "escalated" || sev != "critical" {
		t.Fatal(escalation, sev, err)
	}
	if err := db.AcknowledgeAI(ctx, s.RunID, "critical"); err != nil {
		t.Fatal(err)
	}
	if err := db.AcknowledgeAI(ctx, s.RunID, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if n, err := db.AIUnread(ctx, s.RunID); err != nil || n != 4 {
		t.Fatal(n, err)
	}
}
