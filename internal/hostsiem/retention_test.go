package hostsiem

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/hostsource"
	"github.com/kenzietann/omamori/internal/rules"
	"github.com/kenzietann/omamori/internal/store"
)

func TestRetentionReclaimsUnderPressureAndPreservesNextCorrelation(t *testing.T) {
	ctx := t.Context()
	cfg := store.Config{DSN: filepath.Join(t.TempDir(), "pressure.sqlite")}
	db, err := store.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	state := store.HostState{RunID: store.HostRunID("fixture", "journal"), Host: "fixture", Source: "journal", Updated: now, Cursor: "before"}
	records := []store.HostRecord{
		{Event: store.Event{ID: "older", Time: now.Add(-time.Hour), Source: "journal", Ref: "older", Fields: map[string]string{"message": "ordinary traffic"}}},
		{Event: store.Event{ID: "recent", Time: now.Add(-time.Minute), Source: "journal", Ref: "recent"}},
	}
	state, err = db.CommitHost(ctx, state, records, nil)
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.NativeHost("journal")
	if err != nil {
		t.Fatal(err)
	}
	var failures []hostsource.Record
	for i := range 7 {
		failures = append(failures, login(i, "failure", now.Add(-16*time.Minute)))
	}
	state, err = process(ctx, db, set, state, hostsource.Batch{Records: failures, Checkpoint: "first"})
	if err != nil {
		t.Fatal(err)
	}
	p := store.DefaultHostRetention()
	p.Enabled = true
	p, err = db.SetHostRetention(ctx, state.RunID, p)
	if err != nil {
		t.Fatal(err)
	}
	var r retentionLoop
	full := StorageUsage{EventStoreBytes: StoreCapBytes, FreeBytes: minFreeBytes}
	u, err := r.maintain(ctx, db, cfg.DSN, &state, p, full, now)
	if err != nil || u.UsedBytes() >= StoreCapBytes || state.Cursor != "first" || state.Retention.ReclaimedEvents != 1 {
		t.Fatal(u, state, err)
	}
	if _, err = db.GetEvent(ctx, state.RunID, "older"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err = db.GetEvent(ctx, state.RunID, "recent"); err != nil {
		t.Fatal(err)
	}
	incoming := []hostsource.Record{
		login(7, "failure", now.Add(-16*time.Minute)),
		login(8, "failure", now.Add(-16*time.Minute)),
		login(9, "failure", now.Add(-16*time.Minute)),
		login(10, "success", now.Add(-16*time.Minute)),
	}
	state.Updated = now.Add(time.Second)
	state, err = process(ctx, db, set, state, hostsource.Batch{Records: incoming, Checkpoint: "next"})
	if err != nil || state.Cursor != "next" {
		t.Fatal(state, err)
	}
	alerts, err := db.SearchAlerts(ctx, store.Query{RunID: state.RunID, Rule: "ssh_brute_force_success"})
	if err != nil || len(alerts) != 1 || len(alerts[0].EventIDs) != 11 {
		t.Fatal(alerts, err)
	}
}
