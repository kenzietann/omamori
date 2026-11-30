package main

import (
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
	"github.com/kenzietann/omamori/internal/watchconfig"
)

func TestQueueSavedInvestigationFromMonitorSettings(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	ctx := t.Context()
	cfg, err := b.nativeDatabase()
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := time.Now().Add(-time.Hour)
	r, err := db.SaveRun(ctx, store.RunInput{Mode: "tool-review", Made: at, Events: []store.Event{{ID: "ioc", Time: at, Source: "misp", Fields: map[string]string{"status_at_review": "active", "observable_value": "example.test", "intel_source": "synthetic"}}}})
	if err != nil {
		t.Fatal(err)
	}
	setup := tui.Setup{Task: tui.TaskHostAIConfig, Options: tui.Options{AIWatch: tui.AIWatchOptions{Action: "queue", InvestigationRun: r.ID}}}
	if _, err := b.Prepare(setup); err == nil {
		t.Fatal("expected the selected source policy to exclude investigation imports")
	}
	s := watchconfig.Default()
	s.WorkflowScope = watchconfig.NativeInvestigations
	if err := watchconfig.Save(cfg.DSN, s); err != nil {
		t.Fatal(err)
	}
	plan, err := b.Prepare(setup)
	if err != nil || !plan.Local {
		t.Fatal(plan, err)
	}
	plan.Confirm()
	result, err := plan.Run(ctx, nil)
	if err != nil || !result.Complete || !strings.Contains(result.Report, "Queued 1") {
		t.Fatal(result, err)
	}
}
