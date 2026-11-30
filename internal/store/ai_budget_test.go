package store

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestSharedBudgetSurvivesConcurrencyRestartAndMidnight(t *testing.T) {
	ctx := t.Context()
	cfg := Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "budget.sqlite")}
	db, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 11, 19, 23, 59, 58, 0, time.UTC)
	host, err := db.CommitHost(ctx, HostState{RunID: HostRunID("fixture", "journal"), Host: "fixture", Source: "journal", Updated: day}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := db.AIState(ctx, host.RunID)
	if err != nil {
		t.Fatal(err)
	}
	st.LastAttempt = day

	type outcome struct {
		res AIReservation
		err error
	}
	calls := make(chan outcome, 2)
	var wg sync.WaitGroup
	for _, lane := range []string{"native", "workflow"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := db.ReserveAICall(ctx, host.RunID, lane, st, 1000, 1700, 800, 200)
			calls <- outcome{r, e}
		}()
	}
	wg.Wait()
	close(calls)
	var id string
	refused := 0
	for c := range calls {
		if errors.Is(c.err, ErrTokenBudget) {
			refused++
			continue
		}
		if c.err != nil {
			t.Fatal(c.err)
		}
		id = c.res.ID
	}
	if id == "" || refused != 1 {
		t.Fatalf("reservation %q, refused %d", id, refused)
	}
	n, err := db.AIDailyUsage(ctx, day)
	if err != nil || n.Pending != 1000 || n.Charged() != 1000 || n.Calls != 1 {
		t.Fatal(n, err)
	}
	db.Close()
	db, err = Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tomorrow := day.Add(time.Minute)
	st.LastAttempt = tomorrow
	fresh, err := db.ReserveAICall(ctx, host.RunID, "workflow", st, 1000, 1501, 850, 150)
	if err != nil {
		t.Fatal(err)
	}
	// A late acknowledgement of yesterday's request belongs to its dispatch day.
	if err := db.SettleAICall(ctx, id, 650, 15, true); err != nil {
		t.Fatal(err)
	}
	if err := db.SettleAICall(ctx, id, 650, 15, true); err != nil {
		t.Fatal(err)
	}
	n, err = db.AIDailyUsage(ctx, day)
	if err != nil || n.Input != 650 || n.Output != 15 || n.Charged() != 665 || n.Measured != 1 {
		t.Fatal(n, err)
	}
	if err = db.RecoverAISpend(ctx, host.RunID); err != nil {
		t.Fatal(err)
	}
	n, err = db.AIDailyUsage(ctx, tomorrow)
	if err != nil || n.Unknown != 1000 || n.Pending != 0 || n.Measured != 0 {
		t.Fatal(n, err)
	}
	if err = db.SettleAICall(ctx, fresh.ID, 0, 0, false); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ReserveAICall(ctx, host.RunID, "native", st, 1000, 10, 1, 1); !errors.Is(err, ErrTokenBudget) {
		t.Fatal(err)
	}
}

func TestBudgetUpgradePreservesV4EvidenceAndCounts(t *testing.T) {
	ctx := t.Context()
	cfg := Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "v4.sqlite")}
	db, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	host, err := db.CommitHost(ctx, HostState{RunID: HostRunID("fixture", "journal"), Host: "fixture", Source: "journal", Updated: now}, []HostRecord{{Event: Event{ID: "legacy", Time: now, Source: "journal", Ref: "old"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := db.AIState(ctx, host.RunID)
	if err != nil {
		t.Fatal(err)
	}
	st.Tokens, st.Grant = 3175, "legacy-grant"
	if err = db.SetAIState(ctx, host.RunID, st); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"DROP TABLE omamori_ai_spend", "DROP TABLE omamori_workflow_queue", "DROP TABLE omamori_workflow_sources", "DELETE FROM omamori_schema WHERE version>=5"} {
		if _, err = db.sql.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	db, err = Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ready, err := db.AIBudgetReady(ctx)
	if err != nil || !ready {
		t.Fatal(ready, err)
	}
	st, err = db.AIState(ctx, host.RunID)
	if err != nil || st.Tokens != 3175 || st.Grant != "legacy-grant" {
		t.Fatal(st.Tokens, st.Grant, err)
	}
	if _, err := db.GetEvent(ctx, host.RunID, "legacy"); err != nil {
		t.Fatal(err)
	}
	day, err := db.AIDailyUsage(ctx, now)
	if err != nil || day.Calls != 0 {
		t.Fatal(day, err)
	}
}
