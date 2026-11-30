package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
)

func TestCaseWorkflowFromTheTUI(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	setup := func(input tui.CaseOptions) tui.Setup {
		return tui.Setup{Task: tui.TaskResponse, Options: tui.Options{Case: input}}
	}
	const privatePhone = "03-1234-5678"
	plan, c := runPlan(t, b, setup(tui.CaseOptions{Action: "create", Title: "Login alerts", Note: "Contact on " + privatePhone}))
	if c.CaseID == "" || c.CaseVersion != 1 || !strings.Contains(c.Report, "containment") || strings.Contains(plan.Summary+c.Report, privatePhone) {
		t.Fatalf("unexpected creation: %+v", c)
	}
	_, found := runPlan(t, b, setup(tui.CaseOptions{Search: "Login"}))
	if !strings.Contains(found.Report, c.CaseID) {
		t.Fatal(found.Report)
	}
	cfg, err := (storageFlags{}).config(b.storageEnv())
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	at := detectNow
	evidence, err := db.SaveRun(context.Background(), store.RunInput{ID: "r_export", Made: at, Mode: "tool-review",
		Events: []store.Event{{ID: "e1", Source: "trivy", Time: at, Ref: "scan.json", Fields: map[string]string{"time_basis": "time of review"}}},
		Alerts: []store.Alert{{ID: "a1", Rule: "imported", Title: "CVE reported", Level: "high", Time: at, First: at, Last: at, Count: 1, EventIDs: []string{"e1"}, Group: map[string]string{"time_basis": "time of review"}}}})
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	attach := setup(tui.CaseOptions{Action: "attach", ID: c.CaseID, RunID: evidence.ID, AlertID: "a1"})
	runPlan(t, b, attach)
	runPlan(t, b, attach)
	_, opened := runPlan(t, b, setup(tui.CaseOptions{Action: "open", ID: c.CaseID}))
	if opened.CaseVersion != 2 || !strings.Contains(opened.Report, "r_export/a1") || !strings.Contains(opened.Report, "r_export/e1") || strings.Count(opened.Report, "time of review") != 2 {
		t.Fatal(opened.Report)
	}
	update := tui.CaseOptions{Action: "update", ID: c.CaseID, Version: "2", Status: "investigating", Note: "Evidence preserved"}
	_, changed := runPlan(t, b, setup(update))
	if changed.CaseVersion != 3 || !strings.Contains(changed.Report, "[investigating] Evidence preserved") || !strings.Contains(changed.Report, "Contact on") {
		t.Fatal(changed.Report)
	}
	plan, err = b.Prepare(setup(update))
	if err != nil {
		t.Fatal(err)
	}
	plan.Confirm()
	if _, err := plan.Run(context.Background(), nil); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale note update: %v", err)
	}
}
