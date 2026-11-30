package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kenzietann/omamori/internal/taskrun"
	"github.com/kenzietann/omamori/internal/tui"
)

func TestPatchReviewStoredAndSearchable(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	baseline := `{"SchemaVersion":2,"ArtifactName":"server-a","ArtifactType":"rootfs","Results":[{"Class":"os-pkgs","Type":"debian","Target":"debian","Vulnerabilities":[{"PkgName":"demo","VulnerabilityID":"CVE-1234-5678","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH"}]}]}`
	next := `{"SchemaVersion":2,"ArtifactName":"server-a","ArtifactType":"rootfs","Results":[{"Class":"os-pkgs","Type":"debian","Target":"debian","Packages":[{"Name":"demo","Version":"2"}]}]}`
	for name, data := range map[string]string{"before.json": baseline, "after.json": next} {
		if err := os.WriteFile(filepath.Join(b.config.Target, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	opt := tui.PatchOptions{Asset: "prod-a", Owner: "Operations", Due: "2026-12-10", Baseline: "before.json", Followup: "after.json"}
	setup := tui.Setup{Task: tui.TaskPatch, Options: tui.Options{Patch: opt}}
	plan, err := b.Prepare(setup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Run(t.Context(), nil); !errors.Is(err, taskrun.ErrNotConfirmed) {
		t.Fatal(err)
	}
	plan.Confirm()
	var progress []string
	r, err := plan.Run(t.Context(), func(s string) { progress = append(progress, s) })
	if err != nil || !r.Complete || len(progress) < 4 {
		t.Fatal(r, err, progress)
	}
	for _, s := range []string{"fixed_version_observed", "before.json $.Results[0].Vulnerabilities[0]", "after.json $.Results[0].Packages[0]", "SHA-256", "Operations", "2026-12-10", "Stored run:"} {
		if !strings.Contains(r.Report, s) {
			t.Fatal(s, r.Report)
		}
	}
	_, retry := runPlan(t, b, setup)
	if retry.Report != r.Report {
		t.Fatal("the comparison produced another run on retry")
	}
	_, history := runPlan(t, b, tui.Setup{Task: tui.TaskPatch, Options: tui.Options{Patch: tui.PatchOptions{Mode: "history", FilterField: "state", FilterValue: "fixed_version_observed"}}})
	if strings.Count(history.Report, "CVE-1234-5678") != 1 || !strings.Contains(history.Report, "Asset: prod-a · Owner: Operations · Due: 2026-12-10") {
		t.Fatal(history.Report)
	}
	opt.Due = "2026-02-30"
	setup.Options.Patch = opt
	if _, err := b.Prepare(setup); err == nil {
		t.Fatal("accepted impossible due date")
	}
}

func TestTrackBaselineBeforeFollowupAndVerifyAssignment(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	before := `{"SchemaVersion":2,"ArtifactName":"unit-test","ArtifactType":"rootfs","Results":[{"Target":"os","Class":"os-pkgs","Type":"debian","Vulnerabilities":[{"VulnerabilityID":"CVE-2025-6789","PkgName":"demo","FixedVersion":"2","InstalledVersion":"1"},{"VulnerabilityID":"CVE-2025-7890","PkgName":"other","InstalledVersion":"1"}]}]}`
	after := `{"SchemaVersion":2,"ArtifactName":"unit-test","ArtifactType":"rootfs","Results":[{"Target":"os","Class":"os-pkgs","Type":"debian","Packages":[{"Name":"demo","Version":"2"}]}]}`
	basePath := filepath.Join(b.config.Target, "baseline.json")
	if err := os.WriteFile(basePath, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	opt := tui.PatchOptions{Mode: "track", Baseline: "baseline.json", Asset: "web-1", Owner: "Platform", Due: "2026-12-01", Package: "demo", VulnerabilityID: "CVE-2025-6789"}
	setup := tui.Setup{Task: tui.TaskPatch, Options: tui.Options{Patch: opt}}
	_, r := runPlan(t, b, setup)
	if !r.Complete || !strings.Contains(r.Report, "[open] CVE-2025-6789") || strings.Contains(r.Report, "CVE-2025-7890") {
		t.Fatal(r.Report)
	}
	_, trailing, ok := strings.Cut(r.Report, "Stored run: ")
	id, _, _ := strings.Cut(trailing, "\n")
	if !ok || id == "" {
		t.Fatal(r.Report)
	}
	if err := os.WriteFile(filepath.Join(b.config.Target, "followup.json"), []byte(after), 0600); err != nil {
		t.Fatal(err)
	}
	verify := tui.Setup{Task: tui.TaskPatch, Options: tui.Options{Patch: tui.PatchOptions{Mode: "verify", TrackingID: id, Baseline: "baseline.json", Followup: "followup.json"}}}
	_, comparison := runPlan(t, b, verify)
	if !comparison.Complete || !strings.Contains(comparison.Report, "[fixed_version_observed] CVE-2025-6789") || !strings.Contains(comparison.Report, "Based on tracking run: "+id) || !strings.Contains(comparison.Report, "Asset: web-1 · Owner: Platform · Due: 2026-12-01") {
		t.Fatal(comparison.Report)
	}
	// A different report with matching artifact metadata cannot substitute for the assigned baseline.
	if err := os.WriteFile(basePath, []byte(before+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	plan, err := b.Prepare(verify)
	if err != nil {
		t.Fatal(err)
	}
	plan.Confirm()
	if _, err := plan.Run(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatal(err)
	}
}
