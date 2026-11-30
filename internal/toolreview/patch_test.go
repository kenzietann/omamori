package toolreview

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func patchFixture(t *testing.T, artifact, target, kind, stamp string, packages, findings []map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{"SchemaVersion": 2, "ArtifactType": "filesystem", "ArtifactName": artifact, "CreatedAt": stamp, "Results": []any{map[string]any{"Target": target, "Class": "os-pkgs", "Type": kind, "Packages": packages, "Vulnerabilities": findings}}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestPatchComparisonChecksMatchedPackageEvidence(t *testing.T) {
	selection := PatchSelection{}
	p := func(version, arch string) map[string]any {
		return map[string]any{"Name": "sample", "Version": version, "Arch": arch}
	}
	v := func(id, ver string) map[string]any {
		return map[string]any{"PkgName": "sample", "VulnerabilityID": id, "InstalledVersion": ver, "FixedVersion": "2.0, 2.1"}
	}
	prior := patchFixture(t, "demo", "os", "debian", "2026-10-01T00:00:00Z", []map[string]any{p("1.0", "arm64")}, []map[string]any{v("CVE-old", "1.0")})
	for _, tc := range []struct {
		name, target, typ string
		pkgs, vulns       []map[string]any
		state, reason     string
	}{
		{"exact fix", "os", "debian", []map[string]any{p("2.1", "arm64")}, []map[string]any{}, "fixed_version_observed", "exact fixed"},
		{"still reported even on listed fix", "os", "debian", []map[string]any{p("2.0", "arm64")}, []map[string]any{v("CVE-old", "2.0")}, "still_reported", "Both exports"},
		{"inventory unavailable", "os", "debian", []map[string]any{}, []map[string]any{}, "needs_review", "No matching package"},
		{"wrong target", "different", "debian", []map[string]any{p("2.0", "arm64")}, []map[string]any{}, "needs_review", "does not cover"},
		{"wrong ecosystem", "os", "ubuntu", []map[string]any{p("2.0", "arm64")}, []map[string]any{}, "needs_review", "does not cover"},
		{"unknown newer version", "os", "debian", []map[string]any{p("10.0", "arm64")}, []map[string]any{}, "needs_review", "does not exactly match"},
		{"ambiguous inventory", "os", "debian", []map[string]any{p("1.0", "arm64"), p("2.0", "arm64")}, []map[string]any{}, "needs_review", "ambiguous"},
		{"different architecture", "os", "debian", []map[string]any{p("2.0", "amd64")}, []map[string]any{}, "needs_review", "ambiguous"},
		{"no version change", "os", "debian", []map[string]any{p("1.0", "arm64")}, []map[string]any{}, "needs_review", "change"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := selection.CompareTrivy(t.Context(), prior, patchFixture(t, "demo", tc.target, tc.typ, "2026-10-02T00:00:00Z", tc.pkgs, tc.vulns))
			if err != nil || len(r.Rows) != 1 {
				t.Fatalf("%+v %v", r, err)
			}
			f := r.Rows[0].Fields
			if f["state"] != tc.state || !strings.Contains(f["reason"], tc.reason) || f["baseline_ref"] != "$.Results[0].Vulnerabilities[0]" || r.Partial != (tc.state == "needs_review") {
				t.Fatalf("%+v", r)
			}
			if tc.state == "fixed_version_observed" && (f["followup_ref"] != "$.Results[0].Packages[0]" || f["followup_version"] != "2.1") {
				t.Fatal(f)
			}
		})
	}
	next := patchFixture(t, "demo", "os", "debian", "2026-10-02T00:00:00Z", []map[string]any{p("2.0", "arm64")}, []map[string]any{v("CVE-new", "2.0")})
	identified := v("CVE-old", "1.0")
	identified["PkgIdentifier"] = map[string]string{"PURL": "pkg:deb/debian/sample@1.0?arch=arm64"}
	withArch := patchFixture(t, "demo", "os", "debian", "2026-10-01T00:00:00Z", []map[string]any{}, []map[string]any{identified})
	archReport, err := selection.CompareTrivy(t.Context(), withArch, next)
	if err != nil || archReport.Rows[0].Fields["state"] != "fixed_version_observed" {
		t.Fatalf("baseline package URL did not identify the architecture: %+v %v", archReport, err)
	}
	mismatched := []byte(strings.Replace(string(withArch), "arch=arm64", "arch=amd64", 1))
	archReport, err = selection.CompareTrivy(t.Context(), mismatched, next)
	if err != nil || archReport.Rows[0].Fields["state"] != "needs_review" {
		t.Fatalf("baseline architecture mismatch: %+v %v", archReport, err)
	}
	r, err := selection.CompareTrivy(t.Context(), prior, next)
	if err != nil || len(r.Rows) != 2 || r.Rows[1].Fields["state"] != "newly_reported" {
		t.Fatal(r, err)
	}
	for _, data := range [][]byte{[]byte(strings.Replace(string(next), `"demo"`, `"other"`, 1)), []byte(strings.Replace(string(next), "2026-10-02", "2026-09-02", 1)), []byte("{}")} {
		if _, err := selection.CompareTrivy(t.Context(), prior, data); err == nil {
			t.Fatal("accepted wrong artifact, chronology or format")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := selection.CompareTrivy(ctx, prior, next); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
