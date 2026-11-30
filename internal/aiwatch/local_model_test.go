package aiwatch_test

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/aiwatch"
	"github.com/kenzietann/omamori/internal/event"
	"github.com/kenzietann/omamori/internal/rules"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/watchconfig"
)

// This opt-in evaluation uses two small synthetic windows and the production
// loopback provider. The caller chooses an installed model; no live evidence,
// automatic downloads, provider keys or external service are involved.
func TestLocalModelSyntheticTriage(t *testing.T) {
	if os.Getenv("OMAMORI_TEST_LOCAL_AI") != "1" {
		t.Skip("opt-in real local model evaluation")
	}
	endpoint, model := os.Getenv("OMAMORI_TEST_AI_ENDPOINT"), os.Getenv("OMAMORI_TEST_AI_MODEL")
	if endpoint == "" || model == "" {
		t.Fatal("set an explicit loopback endpoint and installed model for this evaluation")
	}
	p, selected, err := watchconfig.LocalOllama(t.Context(), endpoint, model)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	record := func(id string, second int, fields map[string]string) store.Event {
		return store.Event{ID: id, RunID: "host_fixture", Source: "journal", Time: now.Add(time.Duration(second) * time.Second), Fields: fields}
	}
	windows := []struct {
		name   string
		events []store.Event
		want   int
	}{
		{"benign", []store.Event{
			record("first", 1, map[string]string{"process": "sshd", "service": "sshd", "product": "linux", "action": "login", "outcome": "success", "user": "demo-operator", "src_ip": "192.0.2.14", "message": "Accepted public key for demo-operator"}),
			record("second", 2, map[string]string{"process": "time-sync", "product": "linux", "message": "Time synchronized with configured reference."}),
			record("third", 3, map[string]string{"process": "systemd", "product": "linux", "message": "Completed daily package cache refresh."}),
		}, 0},
		{"unruled_suspicious", []store.Event{
			record("first", 1, map[string]string{"process": "sudo", "service": "sudo", "product": "linux", "user": "svc-web", "target_user": "root", "action": "sudo", "outcome": "success", "command": "/opt/fixture/backup --export /srv/restricted/payroll.synthetic --output /tmp/export.fixture", "message": "Service account requested payroll export through a maintenance utility."}),
			record("second", 2, map[string]string{"process": "sudo", "service": "sudo", "product": "linux", "user": "svc-web", "target_user": "root", "action": "sudo", "outcome": "success", "command": "/opt/fixture/transfer --input /tmp/export.fixture --destination receiver.invalid", "message": "Service account requested transfer of the temporary export to receiver.invalid."}),
		}, 1},
	}
	var auth []store.Event
	for i := 0; i < 5; i++ {
		outcome, method := "failure", "password"
		if i == 4 {
			outcome, method = "success", "publickey"
		}
		auth = append(auth, record(fmt.Sprintf("auth%d", i), i*3+1, map[string]string{"product": "linux", "process": "sshd", "service": "sshd", "action": "login", "outcome": outcome, "auth_method": method, "user": "service-deploy", "src_ip": "192.0.2.57"}))
	}
	windows = append(windows, struct {
		name   string
		events []store.Event
		want   int
	}{"below_threshold_authentication", auth, 1})
	set, err := rules.NativeHost("journal")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range windows {
		t.Run(w.name, func(t *testing.T) {
			var native []event.Event
			for _, r := range w.events {
				native = append(native, event.Event{Time: r.Time, Ref: r.ID, Source: r.Source, Fields: r.Fields})
			}
			if hits := set.Evaluate(native); len(hits.Alerts) != 0 {
				t.Fatal("fixture unexpectedly triggers a rule")
			}
			res, e := aiwatch.ReviewWithLimit(t.Context(), p, t.TempDir(), w.events, 1024)
			t.Logf("model=%s rules=0 checked=%d suppressed=%d rejected=%t tokens=%d", selected, len(res.Findings), res.Suppressed, e != nil, res.TokensUsed)
			for _, f := range res.Findings {
				t.Logf("category=%s relation=%s priority=%s evidence_fields=%d", f.Category, f.Relation, f.Level, len(f.Evidence))
			}
			if e != nil {
				t.Fatal(e)
			}
			if w.want == 0 && len(res.Findings) != 0 || w.want > 0 && len(res.Findings) == 0 {
				t.Errorf("model did not meet the expected synthetic triage result")
			}
		})
	}
}
