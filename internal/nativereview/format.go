// Package nativereview defines the closed vocabularies shared by the native AI
// checker and providers supporting grammar-constrained output. Schema inputs
// are synthetic event aliases and allowlisted field names, never raw evidence.
package nativereview

import (
	"slices"
	"strconv"
	"strings"
)

const MaxEvents = 32
const MaxFindings = 3
const MaxCitations = 12

var fields = []string{"action", "outcome", "process", "service", "user", "target_user", "src_ip", "dst_ip", "command", "message", "unit", "uid", "pid", "auth_method", "file", "sha256", "program", "cause", "parent_process", "subsystem", "log_category", "log_level", "src_port", "dst_port", "protocol"}
var categories = []string{"authentication", "privilege", "process", "persistence", "network", "data_access", "defense_change", "other"}

func Fields() []string { return slices.Clone(fields) }
func ValidRefs(refs []string) bool {
	if len(refs) > MaxEvents*len(fields) {
		return false
	}
	seen := map[string]bool{}
	for _, ref := range refs {
		id, field, ok := strings.Cut(ref, ".")
		if !ok || len(id) < 2 || id[0] != 'e' || (!slices.Contains(fields, field) && !workflowField(field)) || seen[ref] {
			return false
		}
		number, err := strconv.Atoi(id[1:])
		if err != nil || number < 1 || number > MaxEvents || "e"+strconv.Itoa(number) != id {
			return false
		}
		seen[ref] = true
	}
	return true
}

// JSONSchema constrains the model to selecting actual visible fields. Relations,
// severity and factual summaries are computed independently by the local checker.
func JSONSchema(refs []string) map[string]any {
	enum := func(values []string) map[string]any {
		return map[string]any{"type": "string", "enum": slices.Clone(values)}
	}
	allowedCategories := categories
	if slices.Contains(refs, "e1.workflow_type") {
		allowedCategories = []string{"triage"}
	}
	item := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"category", "evidence"}, "properties": map[string]any{
		"category": enum(allowedCategories), "evidence": map[string]any{"type": "array", "items": enum(refs), "minItems": 1, "maxItems": MaxCitations},
	}}
	root := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"findings"}, "properties": map[string]any{"findings": map[string]any{"type": "array", "items": item, "maxItems": MaxFindings}}}
	return root
}
