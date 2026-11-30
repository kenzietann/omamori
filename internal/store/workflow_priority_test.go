package store

import "testing"

func TestCompletedNegativeAndInactiveEvidenceNeverQueuesForTriage(t *testing.T) {
	for _, v := range []struct {
		kind   string
		fields map[string]string
	}{
		{"patch-review", map[string]string{"state": "fixed_version_observed", "vulnerability_id": "TEST-1", "package": "demo"}},
		{"stix", map[string]string{"status_at_review": "expired", "observable_value": "example.test"}},
		{"misp", map[string]string{"status_at_review": "revoked", "observable_value": "example.test"}},
		{"clamav", map[string]string{"result": "OK", "signature": "stale signature"}},
		{"sandbox", map[string]string{"action": "sandbox_process", "process": "demo"}},
		{"trivy", map[string]string{"package": "demo"}},
		{"nmap", map[string]string{"process": "demo"}},
	} {
		if got := workflowPriority(v.kind, Event{Fields: v.fields}, Alert{ID: "stale", Level: "critical"}); got != 0 {
			t.Errorf("%s queued with priority %d", v.kind, got)
		}
	}
}
