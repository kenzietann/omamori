package toolreview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// PatchSelection limits an assignment to an exact package and/or advisory.
type PatchSelection struct{ Package, VulnerabilityID string }

func (s PatchSelection) matches(row Row) bool {
	return (s.Package == "" || row.Fields["package"] == s.Package) && (s.VulnerabilityID == "" || row.Fields["vulnerability_id"] == s.VulnerabilityID)
}

type patchScope struct{ target, class, typ string }
type patchPackage struct {
	scope      patchScope
	name, path string
}
type patchIssue struct {
	pkg patchPackage
	id  string
}

type installedPackage struct {
	version, arch, ref string
	ambiguous          bool
}

type patchInventory struct {
	artifact, artifactType, created string
	targets                         map[patchScope]string
	packages                        map[patchPackage]installedPackage
	count                           int
}

func (p *patchInventory) readPackages(ctx context.Context, scope patchScope, index int, raw json.RawMessage) error {
	ref := fmt.Sprintf("$.Results[%d]", index)
	if _, found := p.targets[scope]; found {
		return errors.New("the Trivy export contains duplicate package targets; split it into unambiguous target reports")
	}
	p.targets[scope] = ref
	if len(raw) == 0 {
		return nil
	}
	return array(ctx, raw, func(i int, value json.RawMessage) error {
		p.count++
		if p.count > maxRows {
			return errLimit
		}
		var pkg struct {
			Name, Version, Release, FilePath, Arch string
			Epoch                                  int
		}
		if json.Unmarshal(value, &pkg) != nil || pkg.Name == "" || pkg.Version == "" || pkg.Epoch < 0 {
			return errFormat
		}
		version := pkg.Version
		if pkg.Release != "" {
			version += "-" + pkg.Release
		}
		if pkg.Epoch > 0 {
			version = fmt.Sprintf("%d:%s", pkg.Epoch, version)
		}
		if len(version) > maxField || len(pkg.Name) > maxField || len(pkg.Arch) > maxField || len(pkg.FilePath) > maxField {
			return errLimit
		}
		key := patchPackage{scope, pkg.Name, pkg.FilePath}
		_, ambiguous := p.packages[key]
		p.packages[key] = installedPackage{version, pkg.Arch, fmt.Sprintf("%s.Packages[%d]", ref, i), ambiguous}
		return nil
	})
}

type patchScan struct {
	Report
	patchInventory
}

func readPatchScan(ctx context.Context, data []byte) (patchScan, error) {
	var scan patchScan
	if err := ctx.Err(); err != nil {
		return scan, err
	}
	if len(data) > MaxBytes {
		return scan, errLimit
	}
	if !utf8.Valid(data) {
		return scan, errFormat
	}
	scan.targets = map[patchScope]string{}
	scan.packages = map[patchPackage]installedPackage{}
	err := scan.Report.trivy(ctx, data, &scan.patchInventory)
	return scan, err
}

func issueOf(r Row) patchIssue {
	f := r.Fields
	return patchIssue{patchPackage{patchScope{f["target"], f["package_class"], f["package_type"]}, f["package"], f["package_path"]}, f["vulnerability_id"]}
}

func fixedVersion(observed, listed string) bool {
	for _, version := range strings.Split(listed, ",") {
		if observed != "" && observed == strings.TrimSpace(version) {
			return true
		}
	}
	return false
}

// CompareTrivy compares supplied scanner observations. A disappearance is never
// sufficient for verification: the follow-up must identify the same package and
// contain a different installed version explicitly named by the baseline advisory.
func (selection PatchSelection) CompareTrivy(ctx context.Context, baseline, followup []byte) (Report, error) {
	before, err := readPatchScan(ctx, baseline)
	if err != nil {
		return Report{}, fmt.Errorf("baseline: %w", err)
	}
	after, err := readPatchScan(ctx, followup)
	if err != nil {
		return Report{}, fmt.Errorf("follow-up: %w", err)
	}
	if before.artifact != "" && after.artifact != "" && before.artifact != after.artifact || before.artifactType != "" && after.artifactType != "" && before.artifactType != after.artifactType {
		return Report{}, errors.New("the reports identify different Trivy artifacts; compare exports for the same asset")
	}
	if before.created != "" && after.created != "" {
		first, e1 := time.Parse(time.RFC3339Nano, before.created)
		last, e2 := time.Parse(time.RFC3339Nano, after.created)
		if e1 != nil || e2 != nil || last.Before(first) {
			return Report{}, errors.New("the follow-up must be dated at or after the baseline")
		}
	}
	old := map[patchIssue][]Row{}
	next := map[patchIssue][]Row{}
	var order []patchIssue
	for _, row := range before.Rows {
		if !selection.matches(row) {
			continue
		}
		key := issueOf(row)
		if len(old[key]) == 0 {
			order = append(order, key)
		}
		old[key] = append(old[key], row)
	}
	for _, row := range after.Rows {
		if !selection.matches(row) {
			continue
		}
		key := issueOf(row)
		if len(old[key]) == 0 && len(next[key]) == 0 {
			order = append(order, key)
		}
		next[key] = append(next[key], row)
	}
	var out Report
	counts := map[string]int{}
	for _, issue := range order {
		if err := ctx.Err(); err != nil {
			return Report{}, err
		}
		pkg := issue.pkg
		prior, later := old[issue], next[issue]
		fields := map[string]string{"target": pkg.scope.target, "package": pkg.name, "package_path": pkg.path, "package_class": pkg.scope.class, "package_type": pkg.scope.typ, "vulnerability_id": issue.id}
		row := Row{Fields: fields}
		if len(prior) > 0 {
			fields["baseline_ref"], fields["baseline_version"], fields["fixed_version"] = prior[0].Ref, prior[0].Fields["installed_version"], prior[0].Fields["fixed_version"]
			row.Ref = "baseline " + prior[0].Ref
		}
		if len(later) > 0 {
			fields["followup_ref"], fields["followup_version"] = later[0].Ref, later[0].Fields["installed_version"]
			row.Ref = "follow-up " + later[0].Ref
		}
		var state, reason string
		switch {
		case len(prior) > 1 || len(later) > 1:
			state, reason = "needs_review", "Multiple package findings share this target, path and ID."
			fields["baseline_matches"], fields["followup_matches"] = fmt.Sprint(len(prior)), fmt.Sprint(len(later))
		case len(prior) == 0:
			state, reason = "newly_reported", "Reported only in the selected follow-up."
		case len(later) > 0:
			state, reason = "still_reported", "Both exports report this finding for the same package."
		default:
			state = "needs_review"
			candidate, found := after.packages[pkg]
			priorPkg, hadPrior := before.packages[pkg]
			arch := prior[0].Fields["package_arch"]
			if hadPrior && arch == "" {
				arch = priorPkg.arch
			}
			if resultRef := after.targets[pkg.scope]; resultRef != "" {
				fields["followup_ref"] = resultRef
			}
			if found && !candidate.ambiguous {
				fields["followup_ref"], fields["followup_version"] = candidate.ref, candidate.version
			}
			switch {
			case before.artifact == "" || after.artifact == "" || before.artifactType == "" || after.artifactType == "":
				reason = "The two exports do not both identify the asset and artifact type."
			case pkg.scope.typ == "" || (pkg.scope.class != "os-pkgs" && pkg.scope.class != "lang-pkgs"):
				reason = "The scanner did not identify the package ecosystem."
			case after.targets[pkg.scope] == "":
				reason = "The follow-up does not cover this target and package ecosystem."
			case !found:
				reason = "No matching package inventory entry in the follow-up. Include the full package list."
			case candidate.ambiguous || arch != candidate.arch || hadPrior && (priorPkg.ambiguous || priorPkg.arch != arch || priorPkg.version != fields["baseline_version"]):
				reason = "Package instance, architecture or baseline inventory is ambiguous."
			case fields["baseline_version"] == "" || fields["baseline_version"] == candidate.version:
				reason = "The exports do not demonstrate a change from the affected version."
			case !fixedVersion(candidate.version, fields["fixed_version"]):
				reason = "The observed version does not exactly match a baseline fixed version."
			default:
				state, reason = "fixed_version_observed", "Follow-up inventory shows the exact fixed version and the finding is absent."
			}
		}
		fields["state"], fields["reason"] = state, reason
		counts[state]++
		if err := out.add(row); err != nil {
			return Report{}, err
		}
	}
	out.Partial = len(out.Rows) == 0 || counts["needs_review"] > 0 || before.Partial || after.Partial
	out.Summary = fmt.Sprintf("%d still reported · %d newly reported · %d exact fixed versions observed · %d need review.", counts["still_reported"], counts["newly_reported"], counts["fixed_version_observed"], counts["needs_review"])
	if before.Partial || after.Partial {
		out.Summary += " The exports contain missing or non-package result coverage."
	}
	if before.created == "" || after.created == "" {
		out.Summary += " Export order was selected by the operator; one or both scan timestamps are missing."
	}
	return out, nil
}

// TrackTrivy records reported baseline findings before a follow-up exists.
func (selection PatchSelection) TrackTrivy(ctx context.Context, data []byte) (Report, error) {
	report, err := Parse(ctx, "trivy", data)
	if err != nil {
		return Report{}, err
	}
	report.Rows = slices.DeleteFunc(report.Rows, func(row Row) bool { return !selection.matches(row) })
	for i := range report.Rows {
		row := &report.Rows[i]
		row.Fields["baseline_ref"] = row.Ref
		row.Fields["baseline_version"] = row.Fields["installed_version"]
		row.Fields["state"] = "open"
		row.Fields["reason"] = "Reported in the baseline; a follow-up scan is pending."
		row.Title, row.Level = "", ""
		row.Ref = "baseline " + row.Ref
	}
	report.Summary = fmt.Sprintf("%d baseline package findings in this assignment. Full report: ", len(report.Rows)) + report.Summary
	return report, nil
}
