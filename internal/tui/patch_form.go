package tui

import "slices"

const TaskPatch = "patch-verification"

type PatchOptions struct{ Mode, Asset, Owner, Due, Baseline, Followup, TrackingID, Package, VulnerabilityID, FilterField, FilterValue, Page string }

var patchMode = formField{key: "patchMode", label: "Action", choices: []choice{{"track", "Track open baseline findings"}, {"verify", "Verify a tracked baseline"}, {"compare", "Compare two untracked exports"}, {"history", "Search tracked patch reviews"}}}
var patchPage = formField{key: "patchPage", label: "Page (25 findings per page)", limit: 6}
var patchAsset = formField{key: "patchAsset", label: "Asset identifier", required: "Enter the asset whose report you reviewed.", limit: 160}
var patchOwner = formField{key: "patchOwner", label: "Remediation owner", required: "Enter the person or team following up.", limit: 160}
var patchDue = formField{key: "patchDue", label: "Due date (YYYY-MM-DD)", required: "Enter the due date.", limit: 10}
var patchBase = formField{key: "patchBaseline", label: "Baseline Trivy JSON inside the evidence folder", required: "Enter the baseline report path.", limit: pathLimit}
var patchNext = formField{key: "patchFollowup", label: "Follow-up Trivy JSON inside the evidence folder", required: "Enter the follow-up report path.", limit: pathLimit}
var patchFields = map[string][]formField{
	"track": {patchAsset, patchOwner, patchDue, patchBase,
		{key: "patchPackage", label: "Exact package (optional)", limit: 240},
		{key: "patchCVE", label: "Exact vulnerability ID (optional)", limit: 160}, patchPage},
	"compare": {patchAsset, patchOwner, patchDue, patchBase, patchNext, patchPage},
	"verify":  {{key: "patchTracking", label: "Run ID from Track open baseline findings", limit: 80, required: "Enter the baseline tracking run ID."}, patchBase, patchNext, patchPage},
	"history": {
		{key: "patchFilterField", label: "Match field", choices: []choice{{"asset", "Asset"}, {"owner", "Owner"}, {"state", "State"}, {"vulnerability_id", "Vulnerability ID"}, {"due", "Due date"}, {"package", "Package"}}},
		{key: "patchFilterValue", label: "Exact value (leave empty for all tracked findings)", limit: 240}, patchPage,
	},
}

func (m Model) patchFormFields() []formField {
	return slices.Concat(forms[TaskPatch], patchFields[m.fieldValue(patchMode)])
}
func (m Model) patchOptions() PatchOptions {
	if m.task != TaskPatch {
		return PatchOptions{}
	}
	return PatchOptions{TrackingID: m.formValue("patchTracking"), Package: m.formValue("patchPackage"), VulnerabilityID: m.formValue("patchCVE"), Mode: m.formValue("patchMode"), Asset: m.formValue("patchAsset"), Owner: m.formValue("patchOwner"), Due: m.formValue("patchDue"), Baseline: m.formValue("patchBaseline"), Followup: m.formValue("patchFollowup"), FilterField: m.formValue("patchFilterField"), FilterValue: m.formValue("patchFilterValue"), Page: m.formValue("patchPage")}
}
