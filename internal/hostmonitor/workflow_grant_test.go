package hostmonitor

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/outbound"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/watchconfig"
)

type grantCapture struct {
	*fixtureProvider
	packet string
}

func (p *grantCapture) Send(ctx context.Context, r outbound.SafeRequest) (outbound.Response, error) {
	p.packet = r.Request().Messages[0].Text
	return p.fixtureProvider.Send(ctx, r)
}

// A fixture source can choose its report timestamp, and clocks can move back.
// Ordering must follow the original SQLite insertion, independent of when the
// operator queues a run or when the originating sensor says the event occurred.
func TestCloudInvestigationRequiresPostGrantSourceInsertion(t *testing.T) {
	w, _, settings, p, now := fixture(t)
	*now = time.Now().UTC()
	ctx := t.Context()
	provider := &grantCapture{fixtureProvider: p}
	w.resolve = func(context.Context, string, watchconfig.Settings) (outbound.Provider, string, error) {
		return provider, "fixture", nil
	}
	save := func(id string, made time.Time) {
		t.Helper()
		_, err := w.db.SaveRun(ctx, store.RunInput{ID: id, Mode: "patch-review", Made: made, Events: []store.Event{{ID: "ev", Time: made, Source: "patch-review", Fields: map[string]string{"state": "needs_review", "package": id, "vulnerability_id": "TEST-1"}}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	queue := func(id string) {
		t.Helper()
		if receipt, err := w.db.QueueInvestigation(ctx, id, ""); err != nil || receipt.Added != 1 {
			t.Fatal(receipt, err)
		}
	}
	save("old_source", now.Add(24*time.Hour))
	settings.WorkflowScope, settings.Provider, settings.Model = watchconfig.NativeInvestigations, "openai", "fixture"
	settings.RemoteConsent, settings.RemoteSince = "fixture-grant", now.Add(-time.Minute)
	if err := w.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	queue("old_source")
	if err := w.cycle(ctx); err != nil || provider.calls != 0 {
		t.Fatalf("pre-grant source received by provider: %d calls, %v", provider.calls, err)
	}
	save("new_source", now.Add(-24*time.Hour))
	queue("new_source")
	if err := w.cycle(ctx); err != nil || provider.calls != 1 || !strings.Contains(provider.packet, "new_source") || strings.Contains(provider.packet, "old_source") {
		t.Fatalf("post-grant insertion not reviewed independently: %d calls, %v", provider.calls, err)
	}
}

func TestLegacyInvestigationWithoutInsertionReceiptStaysLocal(t *testing.T) {
	w, _, settings, p, now := fixture(t)
	*now = time.Now().UTC()
	ctx := t.Context()
	// Restore a schema-v4 fixture: immutable evidence exists, but no durable
	// insertion receipt exists for it. Even a future source timestamp proves
	// nothing about permission to export it to a subsequently approved model.
	legacy, err := w.db.SaveRun(ctx, store.RunInput{ID: "legacy_source", Mode: "patch-review", Made: now.Add(24 * time.Hour), Events: []store.Event{{ID: "ev", Time: *now, Source: "patch-review", Fields: map[string]string{"package": "legacy_lib", "state": "open", "vulnerability_id": "TEST-2"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", w.path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	rows, err := raw.QueryContext(ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'omamori_workflow_*'")
	if err != nil {
		t.Fatal(err)
	}
	var added []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		added = append(added, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	for _, table := range append(added, "omamori_ai_spend") {
		if _, err := raw.ExecContext(ctx, "DROP TABLE "+table); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.ExecContext(ctx, "DELETE FROM omamori_schema WHERE version>4"); err != nil {
		t.Fatal(err)
	}
	w.db, err = store.Open(ctx, store.Config{Driver: "sqlite", DSN: w.path})
	if err != nil {
		t.Fatal(err)
	}
	defer w.db.Close()
	settings.WorkflowScope, settings.Provider, settings.Model = watchconfig.NativeInvestigations, "openai", "fixture"
	settings.RemoteConsent, settings.RemoteSince = "replacement-grant", now.Add(-time.Minute)
	if err := w.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.QueueInvestigation(ctx, legacy.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := w.cycle(ctx); err != nil || p.calls != 0 {
		t.Fatalf("unreceipted legacy data was selected: %d calls, %v", p.calls, err)
	}
	kept, err := w.db.GetRun(ctx, legacy.ID)
	if err != nil || kept.Digest != legacy.Digest || kept.EventCount != 1 {
		t.Fatal(kept, err)
	}
}
