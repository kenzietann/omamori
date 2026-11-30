package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/hostsource"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
)

const nativeDraftReply = `logsource:
  service: demo_service
detection:
  matched:
    action: demo_observation
    message|contains: fixture_marker
  condition: matched
tests:
  - name: matching
    events:
      - {service: demo_service, action: demo_observation, message: fixture_marker}
    expect: {alerts: 1}
  - name: different observation
    events:
      - {service: demo_service, action: demo_observation, message: ordinary}
    expect: {alerts: 0}
`

func TestRuleDraftUsesBoundedNativeEvidenceAndVerifiesBeforeSaving(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "observations.sqlite")
	provider := &analystProvider{answer: nativeDraftReply}
	b := ruleBackend(t, "", provider)
	b.env.lookupEnv = func(name string) string {
		if name == "OMAMORI_DB_DSN" {
			return dbPath
		}
		return ""
	}
	setup := tui.Setup{Task: tui.TaskRuleDraft, ProviderID: "openai", Model: "test", Key: "fake-key", Options: tui.Options{NativeRule: true}, Rule: tui.RuleInput{Goal: "Detect demo service marker events", Title: "Host marker", Examples: fmt.Sprintf("%064x", 1), Level: "low"}}
	if _, err := b.Prepare(setup); err == nil {
		t.Fatal("accepted missing native evidence")
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatal("preview created a database")
	}
	db, err := store.Open(t.Context(), store.Config{Driver: "sqlite", DSN: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	id, err := b.nativeRunID()
	if err != nil {
		t.Fatal(err)
	}
	host, _ := os.Hostname()
	now := detectNow.UTC()
	var records []store.HostRecord
	for n := 1; n <= nativeDraftContext+2; n++ {
		e := store.Event{ID: fmt.Sprintf("%064x", n), Time: now.Add(time.Duration(n) * time.Second), Source: hostsource.ID(), Ref: fmt.Sprintf("fixture:%d", n), Fields: map[string]string{"service": "demo_service", "action": "demo_observation", "message": "ordinary"}}
		if n == 1 {
			e.Fields["message"] = "fixture_marker"
			e.Fields["aux"] = "AKIAIOSFODNN7EXAMPLE"
		}
		records = append(records, store.HostRecord{Event: e})
	}
	_, err = db.CommitHost(t.Context(), store.HostState{RunID: id, Host: host, Source: hostsource.ID(), Updated: now}, records, nil)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.Prepare(setup)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.Summary, "newest 512 native host events and 1 additional selected") || strings.Contains(plan.Preview, "AKIAIOSFODNN7EXAMPLE") || len(provider.sent) != 0 {
		t.Fatalf("wrong preview or source scope: %s", plan.Summary)
	}
	if _, err := plan.Run(t.Context(), nil); err == nil || len(provider.sent) != 0 {
		t.Fatal("unconfirmed provider request")
	}
	plan.Confirm()
	res, err := plan.Run(t.Context(), nil)
	if err != nil || !res.Complete || !strings.Contains(res.Report, "bounded snapshot") || len(provider.sent) != 1 {
		t.Fatalf("result=%v err=%v", res, err)
	}
	if _, err := os.Stat(filepath.Join(res.SavedTo, "rule.yml")); err != nil {
		t.Fatal(err)
	}
	setup.Rule.Examples = fmt.Sprintf("fixture:%d", nativeDraftContext+2)
	plan, err = b.Prepare(setup)
	if err != nil || !strings.Contains(plan.Summary, "0 additional selected") {
		t.Fatal(plan.Summary, err)
	}
	setup.Rule.Examples = "fixture:1"
	if _, err := b.Prepare(setup); err == nil {
		t.Fatal("accepted older unbounded source reference")
	}
	setup.Rule.Examples = fmt.Sprintf("%064x", 99999)
	if _, err := b.Prepare(setup); err == nil || len(provider.sent) != 1 {
		t.Fatal("accepted unknown event ID or sent preview")
	}
}
