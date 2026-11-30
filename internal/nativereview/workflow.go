package nativereview

import "slices"

// These are source-specific external packet fields. Native Fields() stays
// unchanged: enabling a host-only policy cannot broaden its data projection.
var workflowFields = map[string][]string{
	"suricata":     {"signal", "signature", "signature_id", "action", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "host", "sensor"},
	"wazuh":        {"signal", "signature", "wazuh_rule_id", "action", "outcome", "src_ip", "dst_ip", "process", "service", "user", "host", "sensor"},
	"detect":       {"signal", "action", "outcome", "src_ip", "dst_ip", "process", "service", "user", "host", "signature", "command", "unit", "sha256"},
	"forensics":    {"signal", "action", "process", "file", "sha256", "user", "host", "unit", "command", "program"},
	"trivy":        {"vulnerability_id", "package", "scanner_severity", "installed_version", "fixed_version", "target", "cisa_kev", "time_basis"},
	"patch-review": {"vulnerability_id", "package", "state", "baseline_version", "followup_version", "fixed_version", "asset", "target", "time_basis"},
	"clamav":       {"signature", "file", "result", "sha256", "time_basis"},
	"sandbox":      {"signature", "sha256", "scanner_severity", "action", "time_basis"},
	"misp":         {"observable_value", "intel_source", "status_at_review", "observable_type", "valid_from", "expires", "match_field", "time_basis"},
	"stix":         {"observable_value", "intel_source", "status_at_review", "observable_type", "valid_from", "expires", "time_basis"},
}

func WorkflowFields(source string) []string {
	f, ok := workflowFields[source]
	if !ok {
		return nil
	}
	return slices.Concat([]string{"workflow_type"}, f, []string{"evidence_source", "triage_priority"})
}
func workflowField(key string) bool {
	if key == "workflow_type" || key == "evidence_source" || key == "triage_priority" {
		return true
	}
	for _, fs := range workflowFields {
		if slices.Contains(fs, key) {
			return true
		}
	}
	return false
}
