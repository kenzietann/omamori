package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kenzietann/omamori/internal/pathguard"
	"github.com/kenzietann/omamori/internal/taskrun"
	"github.com/kenzietann/omamori/internal/tui"
)

func TestCoverageReadsActualTagsAndExportsAfterConfirmation(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	folder := t.TempDir()
	const rules = `title: Login failed
name: sample_failed
tags: [attack.t1110, attack.T1110, attack.t1110.001, attack.credential_access]
detection:
  selection: {outcome: failure}
  condition: selection
---
title: Login succeeded
name: sample_ok
tags: [attack.initial_access]
detection:
  selection: {outcome: success}
  condition: selection
`
	if err := os.WriteFile(filepath.Join(folder, "logins.yml"), []byte(rules), 0600); err != nil {
		t.Fatal(err)
	}
	opts := tui.Options{Rules: folder, FileRules: "none", CoverageFilter: "T1110.001", Navigator: true}
	plan, err := b.Prepare(tui.Setup{Task: tui.TaskCoverage, Options: opts})
	if err != nil || !plan.Local {
		t.Fatal(plan, err)
	}
	if _, err = plan.Run(context.Background(), nil); !errors.Is(err, taskrun.ErrNotConfirmed) {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.config.OutputBase); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("export created during preview: %v", err)
	}
	plan.Confirm()
	r, err := plan.Run(context.Background(), nil)
	if err != nil || !strings.Contains(r.Report, "Loaded rules: 2 · tagged: 1 · unmapped: 1") || !strings.Contains(r.Report, "T1110.001  (1 rule") {
		t.Fatal(r, err)
	}
	data, err := os.ReadFile(r.SavedTo)
	if err != nil {
		t.Fatal(err)
	}
	var layer struct {
		Domain     string
		Versions   map[string]string
		Techniques []navigatorTechnique
	}
	if err := json.Unmarshal(data, &layer); err != nil {
		t.Fatal(err)
	}
	if layer.Domain != "enterprise-attack" || layer.Versions["layer"] != "4.5" || len(layer.Techniques) != 1 || layer.Techniques[0].ID != "T1110.001" || layer.Techniques[0].Score != 1 || !strings.Contains(layer.Techniques[0].Comment, "sample_failed") {
		t.Fatalf("layer: %+v", layer)
	}
	opts.Navigator, opts.CoverageFilter = false, "login"
	_, result := runPlan(t, b, tui.Setup{Task: tui.TaskCoverage, Options: opts})
	if !strings.Contains(result.Report, "T1110  (1 rule") || !strings.Contains(result.Report, "T1110.001  (1 rule") || result.SavedTo != "" {
		t.Fatal(result)
	}
	b.config.OutputBase = folder
	opts.Navigator = true
	if _, err := b.Prepare(tui.Setup{Task: tui.TaskCoverage, Options: opts}); !errors.Is(err, pathguard.ErrFoldersOverlap) {
		t.Fatalf("write into inputs: %v", err)
	}
}

func TestBuiltinCoverageIncludesForensicAndFileRules(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	_, result := runPlan(t, b, tui.Setup{Task: tui.TaskCoverage, Options: tui.Options{CoverageFilter: "T1098.004"}})
	if !strings.Contains(result.Report, "T1098.004") || !strings.Contains(result.Report, "file · ") || !strings.Contains(result.Report, "event · ") {
		t.Fatal(result.Report)
	}
}
