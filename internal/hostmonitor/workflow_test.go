package hostmonitor

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/watchconfig"
)

func workflowAlert(id, level, eventID string, now time.Time) store.Alert {
	return store.Alert{ID: id, Rule: "fixture_signature", Title: "Fixture sensor finding", Level: level, Time: now, First: now, Last: now, Count: 1, EventIDs: []string{eventID}}
}

func TestSensorWorkflowDedupInboxAndNotification(t *testing.T) {
	w, _, _, provider, now := fixture(t)
	*now = time.Now().UTC()
	ctx := t.Context()
	cursor := store.WatchCursor{File: "eve.jsonl"}
	add := func(id, level, addr string) {
		e := store.Event{ID: strings.Repeat(id, 64), Time: *now, Source: "suricata", Ref: "eve.jsonl:1", Fields: map[string]string{"sensor": "demo", "signature": "Synthetic test", "src_ip": addr}}
		cursor.Line++
		cursor.Offset += 100
		var err error
		cursor, err = w.db.CommitWatch(ctx, strings.Repeat("0", 64), cursor, store.RunInput{Mode: "sensor-watch", Made: *now, Events: []store.Event{e}, Alerts: []store.Alert{workflowAlert("a", level, e.ID, *now)}})
		if err != nil {
			t.Fatal(err)
		}
	}
	add("a", "medium", "192.0.2.1")
	add("b", "medium", "192.0.2.1")
	add("c", "low", "192.0.2.3")
	provider.reply = `{"findings":[{"category":"triage","evidence":["e1.signature","e1.src_ip"]}]}`
	if err := w.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	add("d", "medium", "192.0.2.1")
	if err := w.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	counts, err := w.db.WorkflowCounts(ctx)
	if err != nil || counts.Reviewed != 1 || counts.Grouped != 2 || counts.Pending != 0 || provider.calls != 1 {
		t.Fatalf("counts=%+v calls=%d err=%v", counts, provider.calls, err)
	}
	inbox, n, err := w.db.AIInbox(ctx, w.id, 10, 0)
	if err != nil || n != 1 || len(inbox) != 1 || inbox[0].Origin != "workflow" {
		t.Fatalf("inbox=%+v n=%d err=%v", inbox, n, err)
	}
	f := inbox[0].Alert
	ptr, err := w.db.GetEvent(ctx, f.RunID, f.EventIDs[0])
	if err != nil || ptr.Source != "workflow-reference" {
		t.Fatal(ptr, err)
	}
	src, err := w.db.GetEvent(ctx, ptr.Fields["source_run_id"], ptr.Fields["source_event_id"])
	if err != nil || src.Fields["src_ip"] != "192.0.2.1" {
		t.Fatal(src, err)
	}
	delivered := 0
	w.deliver = func(_ context.Context, _ string, _ watchconfig.Settings, n int, _ string) string {
		delivered += n
		return "desktop submitted"
	}
	w.notices(ctx)
	w.notices(ctx)
	if delivered != 1 {
		t.Fatalf("delivered %d", delivered)
	}
	if err := w.db.AcknowledgeAI(ctx, w.id, f.ID); err != nil {
		t.Fatal(err)
	}
	if unread, err := w.db.AIUnread(ctx, w.id); err != nil || unread != 0 {
		t.Fatal(unread, err)
	}
}

func TestInvestigationScopeAndSharedBudget(t *testing.T) {
	w, st, s, p, now := fixture(t)
	*now = time.Now().UTC()
	ctx := t.Context()
	r, err := w.db.SaveRun(ctx, store.RunInput{Mode: "tool-review", Made: now.Add(-48 * time.Hour), Events: []store.Event{{ID: "vuln", Time: *now, Source: "trivy", Fields: map[string]string{"vulnerability_id": "TEST-001", "package": "demo-lib"}}, {ID: "low", Time: *now, Source: "trivy", Fields: map[string]string{"vulnerability_id": "TEST-002", "package": "demo-lib"}}}, Alerts: []store.Alert{workflowAlert("a", "critical", "vuln", *now), workflowAlert("b", "low", "low", *now)}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		rec, err := w.db.QueueInvestigation(ctx, r.ID, "")
		if err != nil || rec.Added != 1-i || rec.Eligible != 1 {
			t.Fatal(rec, err)
		}
	}
	if err := w.cycle(ctx); err != nil || p.calls != 0 {
		t.Fatal(err, p.calls)
	}
	s.WorkflowScope = watchconfig.NativeInvestigations
	s.WorkflowSince = now.Add(-time.Second)
	s.MaxPerHour = 1
	p.reply = `{"findings":[{"category":"triage","evidence":["e1.vulnerability_id","e1.package"]}]}`
	if err := w.cycle(ctx); err != nil || p.calls != 1 {
		t.Fatal(err, p.calls)
	}
	insert(t, w, st, "native1")
	if err := w.cycle(ctx); err != nil || p.calls != 1 {
		t.Fatal(err, p.calls)
	}
	state, err := w.db.AIState(ctx, w.id)
	if err != nil || state.WorkflowReviewed != 1 || state.WorkflowReviews != 1 || state.State != "Rate limited" || state.Cursor != 0 {
		t.Fatal(state, err)
	}
	usage, err := w.db.AIDailyUsage(ctx, *now)
	if err != nil || usage.Calls != 1 || usage.Charged() != 144 {
		t.Fatal(usage, err)
	}
}

func TestWorkflowCloudGrantFencesExistingAndHistoricalEvidence(t *testing.T) {
	w, _, s, p, now := fixture(t)
	*now = time.Now().UTC()
	s.Provider, s.Model, s.RemoteConsent, s.RemoteSince, s.WorkflowScope = "openai", "fixture", "new-grant", now.Add(-time.Minute), watchconfig.NativeInvestigations
	ctx := t.Context()
	add := func(id string, made time.Time) {
		r, err := w.db.SaveRun(ctx, store.RunInput{ID: id, Made: made, Mode: "patch-review", Events: []store.Event{{ID: "test", Time: made, Source: "patch-review", Fields: map[string]string{"vulnerability_id": "TEST-1", "package": "demo", "state": "needs_review"}}}})
		if err != nil {
			t.Fatal(err)
		}
		rc, err := w.db.QueueInvestigation(ctx, r.ID, "")
		if err != nil || rc.Added != 1 {
			t.Fatal(rc, err)
		}
	}
	add("local_only", *now)
	if err := w.cycle(ctx); err != nil || p.calls != 0 {
		t.Fatal(p.calls, err)
	}
	// Backdated reports are eligible when their actual store receipt is new.
	add("backdated_but_new", now.Add(-time.Hour))
	add("future_evidence", *now)
	if err := w.cycle(ctx); err != nil || p.calls != 1 {
		t.Fatal(p.calls, err)
	}
	c, err := w.db.WorkflowCounts(ctx)
	if err != nil || c.Reviewed != 1 || c.Skipped != 1 || c.Pending != 1 {
		t.Fatal(c, err)
	}
}

func TestExpiredAndUnsupportedImportFactsUseNoTokens(t *testing.T) {
	w, _, s, p, now := fixture(t)
	*now = time.Now().UTC()
	s.WorkflowScope = watchconfig.NativeInvestigations
	ctx := t.Context()
	for _, e := range []store.Event{
		{ID: "old", Source: "misp", Fields: map[string]string{"status_at_review": "active", "observable_value": "example.test", "intel_source": "fixture", "expires": now.Add(-time.Minute).Format(time.RFC3339)}},
		{ID: "incomplete", Source: "stix", Fields: map[string]string{"status_at_review": "active", "observable_value": "example.test"}},
	} {
		e.Time = *now
		r, err := w.db.SaveRun(ctx, store.RunInput{Mode: "tool-review", Made: *now, Events: []store.Event{e}})
		if err != nil {
			t.Fatal(err)
		}
		rc, err := w.db.QueueInvestigation(ctx, r.ID, "")
		if err != nil || rc.Added != 1 {
			t.Fatal(rc, err)
		}
		if err := w.cycle(ctx); err != nil || p.calls != 0 {
			t.Fatal(p.calls, err)
		}
	}
	c, err := w.db.WorkflowCounts(ctx)
	if err != nil || c.Skipped != 2 || c.Pending != 0 {
		t.Fatal(c, err)
	}
}
