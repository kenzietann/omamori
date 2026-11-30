package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/tui"
)

func TestIntelAndSandboxHashPivotAndDetection(t *testing.T) {
	const digest = "e8dfffed5679f33a33d46b324ce72d74a9ac141eb7b8ca3d0835f6793676da53"
	folder := filepath.Join("..", "..", "testdata", "fixtures", "tool-exports")
	b := homeBackend(t, folder, nil)
	b.config.Now = func() time.Time { return time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC) }
	for _, i := range []struct{ kind, file string }{{"misp", "intel.misp.json"}, {"stix", "intel.stix.json"}, {"sandbox", "sandbox.json"}} {
		_, res := runPlan(t, b, tui.Setup{Task: tui.TaskToolReview, Options: tui.Options{Store: true, ExportType: i.kind, ExportFile: i.file}})
		if !strings.Contains(res.Report, digest) || !strings.Contains(res.Report, "Stored run:") {
			t.Fatal(i.kind, res.Report)
		}
	}
	_, pivot := runPlan(t, b, tui.Setup{Task: tui.TaskHashPivot, Options: tui.Options{PivotHash: strings.ToUpper(digest)}})
	for _, want := range []string{"misp · 1", "stix · 1", "intel.misp.json", "intel.stix.json", "sandbox.json", "fixture_activity", "Omamori fixture"} {
		if !strings.Contains(pivot.Report, want) {
			t.Fatalf("missing %s: %s", want, pivot.Report)
		}
	}
	b.config.Target = t.TempDir()
	source, err := os.ReadFile(filepath.Join(folder, "eve.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.config.Target, "eve.jsonl"), source, 0600); err != nil {
		t.Fatal(err)
	}
	misp, err := filepath.Abs(filepath.Join(folder, "intel.misp.json"))
	if err != nil {
		t.Fatal(err)
	}
	opts := tui.Options{Indicators: misp, Format: "suricata"}
	plan, result := runPlan(t, b, tui.Setup{Task: tui.TaskDetect, Options: opts})
	if !strings.Contains(plan.Summary, "2 active unique") || !strings.Contains(result.Report, "198.51.100.24") {
		t.Fatal(plan.Summary, result.Report)
	}
	opts.IndicatorExpiry = "2020-01-01T00:00:00Z"
	plan, err = b.Prepare(tui.Setup{Task: tui.TaskDetect, Options: opts})
	if err != nil || !strings.Contains(plan.Summary, "0 active unique") {
		t.Fatal(plan.Summary, err)
	}
}
