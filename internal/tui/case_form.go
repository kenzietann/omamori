package tui

import (
	"maps"
	"slices"
	"strconv"
)

// CaseOptions carries only the fields shown for the selected operation.
type CaseOptions struct {
	Action, ID, Title, Note, Status, Version, RunID, AlertID, Search, Page string
}

var (
	caseAction = formField{key: "caseAction", label: "Action:", choices: []choice{
		{"list", "Find cases"}, {"open", "Read case and timeline"}, {"create", "Create a response case"},
		{"update", "Add a response note"}, {"attach", "Link a stored alert"},
	}}
	caseID     = formField{key: "caseID", label: "Case ID (shown in Find cases):", limit: 80, required: "Enter a case ID."}
	casePage   = formField{key: "casePage", label: "Page (starts at 1):", limit: 8}
	caseFields = map[string][]formField{
		"list": {{key: "caseSearch", label: "Search title or notes (optional):", limit: 300}, casePage},
		"open": {caseID, casePage},
		"create": {{key: "caseTitle", label: "Case title:", limit: 500, required: "Give the case a title."},
			{key: "caseInitial", label: "Opening observation (optional):", limit: 2000}},
		"update": {caseID, {key: "caseVersion", label: "Version shown on the case:", limit: 10, required: "Enter the version you reviewed."},
			{key: "caseStatus", label: "Status after this note:", choices: []choice{{"", "keep current status"}, {"open", "open"}, {"investigating", "investigating"}, {"closed", "closed"}}},
			{key: "caseNote", label: "Response note (action, owner and evidence):", limit: 2000, required: "Enter the response note."}},
		"attach": {caseID, {key: "caseRun", label: "Run ID from stored evidence:", limit: 80, required: "Enter the stored run ID."},
			{key: "caseAlert", label: "Alert ID within that run:", limit: 80, required: "Enter the alert ID."}},
	}
)

func (model Model) formFields() []formField {
	if model.task == TaskHostAIConfig {
		return model.aiWatchFields()
	}
	if hostTask(model.task) {
		return hostFields(model.fieldValue(hostAction), model.fieldValue(retentionMode))
	}
	if model.task == TaskPatch {
		return model.patchFormFields()
	}
	fields := forms[model.task]
	if model.task == TaskHostRules {
		switch model.fieldValue(hostRuleAction) {
		case "enable":
			return []formField{hostRuleAction, hostRuleFile}
		case "disable":
			return []formField{hostRuleAction, hostRuleName}
		default:
			return fields
		}
	}
	if model.task == TaskRuleDraft && model.fieldValue(ruleSource) == "native" {
		var native []formField
		for _, f := range fields {
			switch f.key {
			case "format", "assets", "indicators", "indicatorExpiry":
				continue
			case "examples":
				f.label = "Example host event IDs or recent source references, separated by spaces"
				f.required = "Enter an event ID from Host SIEM or Hunt stored evidence."
			}
			native = append(native, f)
		}
		return native
	}
	if model.task == TaskToolReview {
		kind := model.fieldValue(fields[0])
		if kind == "misp" || kind == "stix" {
			return slices.Concat(fields, []formField{fieldExpiry})
		}
	}
	if model.task == TaskContainment {
		return slices.Concat(fields, defenderFields[model.fieldValue(defenderAction)])
	}
	if model.task == TaskSavedHunts {
		return savedHuntFields(model.fieldValue(savedHuntMode))
	}
	if model.task == TaskResponse {
		return slices.Concat(fields, caseFields[model.fieldValue(caseAction)])
	}
	return fields
}

func (model Model) caseOptions() CaseOptions {
	if model.task != TaskResponse {
		return CaseOptions{}
	}
	note := model.formValue("caseNote")
	if model.formValue("caseAction") == "create" {
		note = model.formValue("caseInitial")
	}
	return CaseOptions{Action: model.formValue("caseAction"), ID: model.formValue("caseID"), Page: model.formValue("casePage"),
		Title: model.formValue("caseTitle"), Note: note, Status: model.formValue("caseStatus"), Version: model.formValue("caseVersion"),
		RunID: model.formValue("caseRun"), AlertID: model.formValue("caseAlert"), Search: model.formValue("caseSearch")}
}

// Return to a read action after a mutation and retain the case the analyst just used.
func (model *Model) rememberCase(result Result) {
	values := maps.Clone(model.formValues)
	if values == nil {
		values = make(map[string]string)
	}
	values["caseAction"], values["caseID"] = "open", result.CaseID
	for _, key := range []string{"casePage", "caseTitle", "caseInitial", "caseStatus", "caseNote", "caseRun", "caseAlert", "caseVersion"} {
		delete(values, key)
	}
	if result.CaseVersion > 0 {
		values["caseVersion"] = strconv.Itoa(result.CaseVersion)
	}
	model.formValues = values
}
