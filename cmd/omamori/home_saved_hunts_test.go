package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
)

func TestSaveRerunAndRemoveHunt(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	now := detectNow.UTC()
	b.config.Now = func() time.Time { return now }
	create := tui.Setup{Task: tui.TaskHunt, Options: tui.Options{HuntSave: "New DNS", HuntSource: "suricata", HuntField: "action", HuntValue: "dns", HuntWindow: "1h", HuntHypothesis: "Unexpected lookups"}}
	_, res := runPlan(t, b, create)
	if !strings.Contains(res.Report, "Saved hunt: New DNS") {
		t.Fatal(res.Report)
	}
	_, res = runPlan(t, b, create)
	db, err := b.openStore(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.SaveRun(t.Context(), store.RunInput{Made: now, Mode: "test", Events: []store.Event{{ID: "e1", Time: now, Source: "suricata", Ref: "dns:1", Fields: map[string]string{"action": "dns"}}}})
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	setup := tui.Setup{Task: tui.TaskSavedHunts, Options: tui.Options{SavedMode: "list"}}
	_, res = runPlan(t, b, setup)
	if !strings.Contains(res.Report, "Unexpected lookups") || !strings.Contains(res.Report, "action: dns") {
		t.Fatal(res.Report)
	}
	setup.Options = tui.Options{SavedMode: "run", SavedName: "new dns"}
	_, res = runPlan(t, b, setup)
	if !strings.Contains(res.Report, "dns:1") {
		t.Fatal(res.Report)
	}
	now = now.Add(2 * time.Hour)
	_, res = runPlan(t, b, setup)
	if !strings.Contains(res.Report, "No matches") {
		t.Fatal(res.Report)
	}
	create.Options.HuntSource = "wazuh"
	plan, err := b.Prepare(create)
	if err != nil {
		t.Fatal(err)
	}
	plan.Confirm()
	if _, err := plan.Run(context.Background(), nil); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	setup.Options.SavedMode = "remove"
	runPlan(t, b, setup)
	db, err = b.openStore(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.GetHunt(t.Context(), "New DNS"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestSavedHuntKeepsFullDefinitionAndOwnPagination(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	now := detectNow.UTC()
	b.config.Now = func() time.Time { return now }
	db, err := b.openStore(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	hypothesis := strings.Repeat("look ", 65) + "final detail"
	h := store.SavedHunt{Kind: "events", Name: "Boundary evidence", Hypothesis: hypothesis, Window: time.Hour, Query: store.Query{Source: "fixture"}}
	if err := db.SaveHunt(t.Context(), h); err != nil {
		t.Fatal(err)
	}
	input := store.RunInput{Made: now, Mode: "test"}
	for i := 0; i < 26; i++ {
		e := store.Event{ID: fmt.Sprintf("id%02d", i), Time: now, Ref: "end-inclusive", Source: "fixture"}
		if i == 25 {
			e.Time = now.Add(-time.Hour)
			e.Ref = "start-inclusive"
		}
		input.Events = append(input.Events, e)
	}
	input.Events = append(input.Events, store.Event{ID: "before", Time: now.Add(-time.Hour - time.Nanosecond), Ref: "outside-before", Source: "fixture"}, store.Event{ID: "after", Time: now.Add(time.Nanosecond), Ref: "outside-after", Source: "fixture"})
	if _, err := db.SaveRun(t.Context(), input); err != nil {
		t.Fatal(err)
	}
	s := tui.Setup{Task: tui.TaskSavedHunts, Options: tui.Options{SavedName: h.Name, SavedMode: "run"}}
	_, first := runPlan(t, b, s)
	if !strings.Contains(first.Report, "final detail") || !strings.Contains(first.Report, "More matches. Open Saved hunts") || !strings.Contains(first.Report, "end-inclusive") || strings.Contains(first.Report, "outside-") {
		t.Fatal(first.Report)
	}
	s.Options.HuntPage = "2"
	_, second := runPlan(t, b, s)
	if !strings.Contains(second.Report, "26–26") || !strings.Contains(second.Report, "start-inclusive") || strings.Contains(second.Report, "outside-") {
		t.Fatal(second.Report)
	}
	// The list describes every supported store filter, including filters created via its API.
	h.Query = store.Query{CaseID: "case_1", Level: "high", Rule: "endpoint_rule", Field: "review_note", Value: ""}
	if got := describeHunt(h); !strings.Contains(got, "case_1") || !strings.Contains(got, "high") || !strings.Contains(got, "endpoint_rule") || !strings.Contains(got, "review_note") {
		t.Fatal(got)
	}
}

func TestFirstSavedHuntsListExplainsHowToSaveWithoutCreatingDatabase(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	cfg, err := (storageFlags{}).config(b.storageEnv())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Prepare(tui.Setup{Task: tui.TaskSavedHunts, Options: tui.Options{SavedMode: "list"}}); err == nil || !strings.Contains(err.Error(), "Hunt stored evidence") || !strings.Contains(err.Error(), "Save these filters as") {
		t.Fatalf("first-use instructions: %v", err)
	}
	if _, err := os.Stat(cfg.DSN); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("listing created the database: %v", err)
	}
}
