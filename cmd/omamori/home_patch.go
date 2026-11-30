package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/toolreview"
	"github.com/kenzietann/omamori/internal/tui"
)

const patchSource = "patch-review"

func (b backend) preparePatch(options tui.PatchOptions) (tui.Plan, error) {
	page, err := resultsPage(options.Page)
	if err != nil {
		return tui.Plan{}, err
	}
	if options.Mode == "history" {
		field := options.FilterField
		if field == "" {
			field = "asset"
		}
		if !slices.Contains([]string{"asset", "owner", "state", "vulnerability_id", "due", "package"}, field) {
			return tui.Plan{}, errors.New("choose a patch review filter")
		}
		query := store.Query{Source: patchSource, Limit: huntPageSize + 1, Offset: (page - 1) * huntPageSize}
		if options.FilterValue != "" {
			query.Field, query.Value = field, options.FilterValue
		}
		summary := fmt.Sprintf("Read patch review history, page %d.", page)
		if query.Field != "" {
			summary += " Filter: " + field + "=" + exportText(field, query.Value)
		}
		return b.prepareStorePlan("Patch verification history", summary, false, func(ctx context.Context, db *store.DB) (tui.Result, error) { return patchHistory(ctx, db, query, page) })
	}
	if options.Mode == "" {
		options.Mode = "compare"
	}
	stepName, summary, err := patchPlanText(options)
	if err != nil {
		return tui.Plan{}, err
	}
	return b.prepareStoreProgressPlan(stepName, summary, options.Mode != "verify", func(ctx context.Context, db *store.DB, step func(string)) (tui.Result, error) {
		progress := func(text string) {
			if step != nil {
				step(text)
			}
		}
		progress("Reading baseline Trivy evidence")
		base, err := readToolExport(b.config.Target, options.Baseline)
		if err != nil {
			return tui.Result{}, fmt.Errorf("baseline: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return tui.Result{}, err
		}
		opt := options
		if opt.Mode == "verify" {
			progress("Verifying baseline identity and loading its assignment")
			if err := trackedPatch(ctx, db, base, &opt); err != nil {
				return tui.Result{}, err
			}
		}
		selection := toolreview.PatchSelection{Package: opt.Package, VulnerabilityID: opt.VulnerabilityID}
		var report toolreview.Report
		var next []byte
		if opt.Mode == "track" {
			progress("Recording open package findings")
			report, err = selection.TrackTrivy(ctx, base)
		} else {
			progress("Reading follow-up Trivy evidence")
			next, err = readToolExport(b.config.Target, opt.Followup)
			if err != nil {
				return tui.Result{}, fmt.Errorf("follow-up: %w", err)
			}
			progress("Comparing reported findings and installed package versions")
			report, err = selection.CompareTrivy(ctx, base, next)
		}
		if err != nil {
			return tui.Result{}, err
		}
		if (opt.Package != "" || opt.VulnerabilityID != "") && len(report.Rows) == 0 {
			return tui.Result{}, errors.New("no package findings match this assignment scope")
		}
		return b.savePatchReview(ctx, db, opt, page, report, base, next, step)
	})
}

func patchPlanText(opt tui.PatchOptions) (string, string, error) {
	if !slices.Contains([]string{"track", "compare", "verify"}, opt.Mode) {
		return "", "", errors.New("choose a patch verification action")
	}
	for _, name := range []string{opt.Baseline, opt.Followup} {
		if name == "" && opt.Mode == "track" && opt.Baseline != "" {
			continue
		}
		if name == "." || !fs.ValidPath(name) || filepath.IsAbs(name) {
			return "", "", errors.New("choose relative Trivy JSON paths inside the evidence folder")
		}
	}
	if opt.Mode != "track" && opt.Baseline == opt.Followup {
		return "", "", errors.New("choose a distinct baseline and follow-up file")
	}
	if opt.Mode == "verify" {
		if len(opt.TrackingID) != 66 || !strings.HasPrefix(opt.TrackingID, "r_") {
			return "", "", errors.New("enter the run ID from a saved baseline assignment")
		}
		return "Verify tracked patch findings", fmt.Sprintf("Use the asset, owner, due date and scope of tracking run %s. Check %s against its saved hash, then compare %s.", singleLine(opt.TrackingID), exportText("", opt.Baseline), exportText("", opt.Followup)), nil
	}
	if strings.TrimSpace(opt.Asset) == "" || strings.TrimSpace(opt.Owner) == "" || len(opt.Owner) > 640 || len(opt.Asset) > 640 || cleanLine(opt.Asset) != opt.Asset || cleanLine(opt.Owner) != opt.Owner {
		return "", "", errors.New("enter a single-line asset identifier and remediation owner")
	}
	if _, err := time.Parse(time.DateOnly, opt.Due); err != nil {
		return "", "", errors.New("enter a real due date as YYYY-MM-DD")
	}
	for _, filter := range []string{opt.Package, opt.VulnerabilityID} {
		if len(filter) > 960 || exportText("", filter) != filter {
			return "", "", errors.New("give a single non-sensitive package name or vulnerability ID")
		}
	}
	details := fmt.Sprintf("Asset %s · owner %s · due %s.", exportText("", opt.Asset), exportText("", opt.Owner), opt.Due)
	if opt.Mode == "track" {
		if opt.Package != "" {
			details += " Package " + opt.Package + "."
		}
		if opt.VulnerabilityID != "" {
			details += " Vulnerability " + opt.VulnerabilityID + "."
		}
		return "Track open patch findings", "Record findings from " + exportText("", opt.Baseline) + " for follow-up. " + details, nil
	}
	return "Verify package fixes", "Compare " + exportText("", opt.Baseline) + " to " + exportText("", opt.Followup) + ". " + details, nil
}

func trackedPatch(ctx context.Context, db *store.DB, base []byte, opt *tui.PatchOptions) error {
	run, err := db.GetRun(ctx, opt.TrackingID)
	if err != nil {
		return err
	}
	var meta struct {
		Operation, Asset, Owner, Due, Package string
		ID                                    string `json:"vulnerability_id"`
		Hash                                  string `json:"baseline_sha256"`
	}
	if run.Mode != patchSource || json.Unmarshal(run.Coverage, &meta) != nil || meta.Operation != "track" {
		return errors.New("the selected run is not a tracked patch baseline")
	}
	if fmt.Sprintf("%x", sha256.Sum256(base)) != meta.Hash {
		return errors.New("the selected baseline differs from the bytes used to assign these findings")
	}
	opt.Asset, opt.Owner, opt.Due, opt.Package, opt.VulnerabilityID = meta.Asset, meta.Owner, meta.Due, meta.Package, meta.ID
	return nil
}

func (b backend) savePatchReview(ctx context.Context, db *store.DB, opt tui.PatchOptions, page int, report toolreview.Report, base, next []byte, step func(string)) (tui.Result, error) {
	baseline, followup := exportText("", opt.Baseline), exportText("", opt.Followup)
	asset, owner := exportText("", opt.Asset), exportText("", opt.Owner)
	baseHash, followHash := fmt.Sprintf("%x", sha256.Sum256(base)), ""
	if opt.Mode != "track" {
		followHash = fmt.Sprintf("%x", sha256.Sum256(next))
	}
	now, _, _ := b.readTime()
	input := store.RunInput{Label: "Trivy patch verification", Mode: patchSource, Made: now.UTC()}
	coverage, err := json.Marshal(map[string]any{"operation": opt.Mode, "tracking_run": opt.TrackingID, "package": opt.Package, "vulnerability_id": opt.VulnerabilityID, "baseline": baseline, "baseline_sha256": baseHash, "followup": followup, "followup_sha256": followHash,
		"asset": asset, "owner": owner, "due": opt.Due, "summary": report.Summary, "partial": report.Partial})
	if err != nil {
		return tui.Result{}, err
	}
	input.Coverage = coverage
	for _, r := range report.Rows {
		r.Fields["asset"], r.Fields["owner"], r.Fields["due"] = asset, owner, opt.Due
		r.Fields["baseline_file"] = baseline
		if followup != "" {
			r.Fields["followup_file"] = followup
		}
		if opt.TrackingID != "" {
			r.Fields["tracking_run"] = opt.TrackingID
		}
	}
	from := (page - 1) * huntPageSize
	label := baseline
	if followup != "" {
		label += " → " + followup
	}
	_, err = exportRows(ctx, report.Rows, &input, patchSource, label, from, true)
	if err != nil {
		return tui.Result{}, err
	}
	if step != nil {
		step("Saving version observations, ownership and source hashes")
	}
	run, err := saveExport(ctx, db, input, b.config.Target, opt.Baseline, report.Rows)
	if err != nil {
		return tui.Result{}, err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "# Patch verification\n\n%s\nAsset: %s · Owner: %s · Due: %s\nBaseline: %s · SHA-256 %s\n", report.Summary, asset, owner, opt.Due, baseline, baseHash)
	if followup != "" {
		fmt.Fprintf(&out, "Follow-up: %s · SHA-256 %s\n", followup, followHash)
	}
	if opt.TrackingID != "" {
		fmt.Fprintf(&out, "Based on tracking run: %s\n", opt.TrackingID)
	}
	fmt.Fprintf(&out, "Stored run: %s\n", run.ID)
	if cfg, e := b.nativeDatabase(); e == nil && cfg.Driver == "sqlite" {
		out.WriteString("AI monitor → Settings → Queue a saved investigation accepts this run ID.\n")
	}
	if opt.Mode == "track" {
		out.WriteString("Choose Verify a tracked baseline when the follow-up report is ready.\n")
	}
	rows := input.Events[min(from, len(input.Events)):min(from+huntPageSize, len(input.Events))]
	for _, r := range rows {
		formatPatchObservation(&out, r.Fields)
	}
	if len(rows) == 0 {
		out.WriteString("\nNo findings on this page.\n")
	}
	if from+len(rows) < len(input.Events) {
		fmt.Fprintf(&out, "\nMore on page %d. Search tracked patch reviews to revisit saved findings.\n", page+1)
	}
	return tui.Result{Complete: !report.Partial, Report: out.String()}, nil
}

func formatPatchObservation(out *strings.Builder, f map[string]string) {
	fmt.Fprintf(out, "\n[%s] %s · %s · %s\n  %s\n", singleLine(f["state"]), singleLine(f["vulnerability_id"]), singleLine(f["package"]), singleLine(f["target"]), singleLine(f["reason"]))
	for _, col := range []struct{ file, ref, version string }{{"baseline_file", "baseline_ref", "baseline_version"}, {"followup_file", "followup_ref", "followup_version"}} {
		if ref := f[col.ref]; ref != "" {
			fmt.Fprintf(out, "  %s %s · version %s\n", singleLine(f[col.file]), singleLine(ref), singleLine(f[col.version]))
		}
	}
	if f["fixed_version"] != "" {
		fmt.Fprintf(out, "  Advisory fixed version: %s\n", singleLine(f["fixed_version"]))
	}
}

func patchHistory(ctx context.Context, db *store.DB, q store.Query, page int) (tui.Result, error) {
	rows, err := db.SearchEvents(ctx, q)
	if err != nil {
		return tui.Result{}, err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "# Patch review history · page %d\n", page)
	if len(rows) == 0 {
		out.WriteString("\nNo matching patch observations on this page.\n")
	}
	for _, e := range rows[:min(len(rows), huntPageSize)] {
		formatPatchObservation(&out, e.Fields)
		fmt.Fprintf(&out, "  Asset: %s · Owner: %s · Due: %s\n  Reviewed %s · %s/%s\n", singleLine(e.Fields["asset"]), singleLine(e.Fields["owner"]), singleLine(e.Fields["due"]), e.Time.UTC().Format(time.RFC3339), e.RunID, e.ID)
	}
	if len(rows) > huntPageSize {
		fmt.Fprintf(&out, "\nMore on page %d.\n", page+1)
	}
	return tui.Result{Complete: true, Report: out.String()}, nil
}
