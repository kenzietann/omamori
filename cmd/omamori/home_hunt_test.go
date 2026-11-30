package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/kev"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/taskrun"
	"github.com/kenzietann/omamori/internal/tui"
)

func TestToolReviewToHuntAndCase(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	fixture, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "tool-exports", "trivy.json"))
	if err != nil {
		t.Fatal(err)
	}
	const catalog = `{"catalogVersion":"2026.11.18","dateReleased":"2026-11-18T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2025-4567","vendorProject":"Example","product":"Example","vulnerabilityName":"Test entry","dateAdded":"2026-11-18","requiredAction":"Apply update."}]}`
	path := kev.CachePath(b.config.OutputBase)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(catalog), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.config.Target, "scan.json"), fixture, 0600); err != nil {
		t.Fatal(err)
	}
	setup := tui.Setup{Task: tui.TaskToolReview, Options: tui.Options{ExportType: "trivy", ExportFile: "scan.json", Store: true}}
	plan, err := b.Prepare(setup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Run(t.Context(), nil); !errors.Is(err, taskrun.ErrNotConfirmed) {
		t.Fatal(err)
	}
	if _, err := b.Prepare(tui.Setup{Task: tui.TaskHunt}); err == nil {
		t.Fatal("unconfirmed review created a database")
	}
	plan.Confirm()
	r, err := plan.Run(t.Context(), nil)
	if err != nil || !r.Complete {
		t.Fatalf("%+v %v", r, err)
	}
	for _, want := range []string{"1 matching package findings", "[high] scan.json $.Results[0].Vulnerabilities[1]", "fixed_version=1.1", "2 events and 2 scanner alerts", "SHA-256:"} {
		if !strings.Contains(r.Report, want) {
			t.Fatalf("missing %q in %s", want, r.Report)
		}
	}
	// Viewing another page (or retrying) later should refer to the same imported evidence.
	b.config.Now = func() time.Time { return detectNow.Add(time.Hour) }
	setup.Options.ExportPage = "2"
	_, repeated := runPlan(t, b, setup)
	if !strings.Contains(repeated.Report, strings.Split(r.Report, "Stored run: ")[1]) {
		t.Fatal("browsing created another run", repeated.Report)
	}
	_, match := runPlan(t, b, tui.Setup{Task: tui.TaskHunt, Options: tui.Options{HuntField: "cisa_kev", HuntValue: "listed", HuntSource: "trivy"}})
	if !strings.Contains(match.Report, "Showing matches 1–1") || !strings.Contains(match.Report, "scan.json $.Results[0].Vulnerabilities[1]") || strings.Contains(match.Report, "CVE-2024-9876") {
		t.Fatal(match.Report)
	}
	_, alerts := runPlan(t, b, tui.Setup{Task: tui.TaskHunt, Options: tui.Options{HuntKind: "alerts", HuntText: "CVE-2025-4567"}})
	if !strings.Contains(alerts.Report, "[high]") || !strings.Contains(alerts.Report, "(time of review)") {
		t.Fatal(alerts.Report)
	}
	runID, _, _ := strings.Cut(strings.Split(r.Report, "Stored run: ")[1], "\n")
	_, created := runPlan(t, b, tui.Setup{Task: tui.TaskResponse, Options: tui.Options{Case: tui.CaseOptions{Action: "create", Title: "Validate update"}}})
	_, suffix, ok := strings.Cut(created.Report, "Case ID: ")
	if !ok {
		t.Fatal(created.Report)
	}
	id, _, _ := strings.Cut(suffix, "\n")
	runPlan(t, b, tui.Setup{Task: tui.TaskResponse, Options: tui.Options{Case: tui.CaseOptions{Action: "attach", ID: id, RunID: runID, AlertID: "a1"}}})
	_, timeline := runPlan(t, b, tui.Setup{Task: tui.TaskResponse, Options: tui.Options{Case: tui.CaseOptions{Action: "open", ID: id}}})
	if !strings.Contains(timeline.Report, "scan.json $.Results[0].Vulnerabilities[1]") || !strings.Contains(timeline.Report, runID+"/a1") {
		t.Fatal(timeline.Report)
	}
}

func TestToolReviewReadsOnlyRegularFilesInTargetAndDefersStorage(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	outside := filepath.Join(t.TempDir(), "report.xml")
	if err := os.WriteFile(outside, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(b.config.Target, "external")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../scan.xml", outside, "external", "."} {
		plan, err := b.Prepare(tui.Setup{Task: tui.TaskToolReview, Options: tui.Options{ExportType: "nmap", ExportFile: name, Store: true}})
		if err == nil {
			plan.Confirm()
			_, err = plan.Run(t.Context(), nil)
		}
		if err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	if _, err := b.Prepare(tui.Setup{Task: tui.TaskHunt}); err == nil {
		t.Fatal("bad input created a store")
	}
	b.env.lookupEnv = func(key string) string {
		if key == "OMAMORI_DB_DRIVER" {
			return "postgres"
		}
		return "hidden-user-token"
	}
	for _, setup := range []tui.Setup{{Task: tui.TaskHunt}, {Task: tui.TaskToolReview, Options: tui.Options{ExportType: "nmap", ExportFile: "review.xml", Store: true}}} {
		plan, err := b.Prepare(setup)
		if err != nil || plan.Local || strings.Contains(plan.Summary, "hidden-user-token") || !strings.Contains(plan.Summary, "postgres database server") {
			t.Fatalf("bad remote plan: %+v %v", plan, err)
		}
	}
}

func TestHuntPaginatesAndHonorsTimeFilter(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	db, err := b.openStore(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	now, _, _ := b.readTime()
	input := store.RunInput{Made: now, Mode: "test"}
	for i := 0; i < 26; i++ {
		input.Events = append(input.Events, store.Event{Time: now, ID: fmt.Sprintf("id%02d", i), Source: "sample", Ref: "ref", Fields: map[string]string{"message": "example"}})
	}
	if _, err := db.SaveRun(t.Context(), input); err != nil {
		t.Fatal(err)
	}
	db.Close()
	_, first := runPlan(t, b, tui.Setup{Task: tui.TaskHunt})
	_, second := runPlan(t, b, tui.Setup{Task: tui.TaskHunt, Options: tui.Options{HuntPage: "2"}})
	if !strings.Contains(first.Report, "More matches") || strings.Contains(first.Report, "id25") || !strings.Contains(second.Report, "Showing matches 26–26") || !strings.Contains(second.Report, "id25") {
		t.Fatal(first.Report, second.Report)
	}
	_, empty := runPlan(t, b, tui.Setup{Task: tui.TaskHunt, Options: tui.Options{HuntTo: "2000-01-01T00:00:00Z"}})
	if !strings.Contains(empty.Report, "No matches") {
		t.Fatal(empty.Report)
	}
}
