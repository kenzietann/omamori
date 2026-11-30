package tui

import "runtime"

func hostTask(task string) bool { return task == TaskHostSIEM || task == TaskHostReview }

var (
	hostAction = formField{key: "hostAction", label: "Action", choices: []choice{
		{"status", "Collector status and available sources"}, {"setup", "Set up native collection"}, {"retention", "Storage & retention"}, {"events", "Recent host events"}, {"alerts", "Recent host alerts"}, {"monitor", "Continuous AI monitor and findings"}, {"review", "Review host alerts with AI"}, {"start", "Start service"}, {"stop", "Stop service"}, {"uninstall", "Remove service"},
	}}
	hostScope     = formField{key: "hostScope", label: "Service scope", choices: []choice{{"auto", "Automatic · use the installed service"}, {"user", "User · starts at login"}, {"system", "System · starts at boot"}}}
	retentionMode = formField{key: "hostRetentionMode", label: "Storage action", choices: []choice{
		{"status", "Storage status"}, {"preview", "Preview automatic cleanup"}, {"enable", "Save automatic retention"},
		{"disable", "Turn off automatic retention"}, {"manual", "Prune by age"},
	}}
	retentionRepeats = formField{key: "hostRepeatMode", label: "macOS repeat handling", choices: []choice{
		{"current", "Use saved setting"}, {"group", "Group two known syspolicyd messages"}, {"keep", "Keep individual events"},
	}}
	retentionRawAge = formField{key: "hostRawAge", label: "Target max age for unlinked host events (e.g. 24h)", limit: 16}
	retentionAge    = formField{key: "hostRetentionAge", label: "Keep evidence from the last (default 30d)", limit: 16}
	retentionApply  = formField{key: "hostRetentionApply", label: "Retention operation", choices: []choice{{"preview", "Preview eligible records"}, {"apply", "Apply pruning"}}}
	detectionMode   = formField{key: "analysisMode", label: "Analysis mode", choices: []choice{{TaskDetect, "Local detection rules"}, {TaskAnalyze, "Detection rules + AI review"}}}
	forensicMode    = formField{key: "analysisMode", label: "Analysis mode", choices: []choice{{TaskForensics, "Local forensic triage"}, {TaskForensicsAnalyze, "Forensic triage + AI review"}}}
)

func hostFields(action, retention string) []formField {
	switch action {
	case "retention":
		fields := []formField{hostAction, retentionMode}
		switch retention {
		case "preview", "enable":
			fields = append(fields, retentionRawAge)
			if runtime.GOOS == "darwin" {
				fields = append(fields, retentionRepeats)
			}
			return fields
		case "manual":
			return append(fields, retentionAge, retentionApply)
		default:
			return fields
		}
	case "events", "alerts", "review", "monitor":
		return []formField{hostAction}
	default:
		return []formField{hostAction, hostScope}
	}
}

const TaskHostRules = "host-rules"

var (
	hostRuleAction = formField{key: "hostRuleAction", label: "Action", choices: []choice{{"list", "List enabled host rules"}, {"enable", "Enable a reviewed rule"}, {"disable", "Disable a host rule"}}}
	hostRuleFile   = formField{key: "hostRuleFile", label: "Reviewed rule file (rule.yml)", limit: pathLimit, required: "Enter the path to the reviewed rule."}
	hostRuleName   = formField{key: "hostRuleName", label: "Enabled rule name", limit: 240, required: "Enter a rule name from the enabled list."}
	ruleSource     = formField{key: "ruleSource", label: "Evidence source", choices: []choice{{"folder", "Selected evidence folder"}, {"native", "Native host events"}}}
)
