package main

import (
	"context"
	"encoding/json"
	"errors"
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

func TestHostReviewFirstRunDoesNotCreateAStoreOrProvider(t *testing.T) {
	b := homeBackend(t, "", nil)
	cfg, err := b.nativeDatabase()
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.prepareHostReview(t.Context(), tui.Setup{Task: tui.TaskHostReview})
	if err != nil || !plan.Local || !strings.Contains(plan.Summary, "No native evidence") {
		t.Fatal(plan, err)
	}
	plan.Confirm()
	r, err := plan.Run(t.Context(), nil)
	if err != nil || !r.Complete {
		t.Fatal(r, err)
	}
	if _, err := os.Stat(cfg.DSN); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preparation created a DB", err)
	}
}

func TestHostReviewUsesRecentStoredEvidenceAndConfirmsBeforeSending(t *testing.T) {
	provider := &analystProvider{answer: `{"claims":[]}`}
	b := homeBackend(t, "", provider)
	cfg, err := b.nativeDatabase()
	if err != nil {
		t.Fatal(err)
	}
	id, err := b.nativeRunID()
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	state := store.HostState{RunID: id, Host: "test-host", Source: hostsource.ID(), State: "active", Updated: detectNow, Gaps: 2}
	var evs []store.HostRecord
	var alerts []store.Alert
	const secret = "AKIAIOSFODNN7EXAMPLE"
	for i := 0; i < 28; i++ {
		ts := detectNow.Add(-time.Duration(i) * time.Minute)
		if i == 27 {
			ts = ts.Add(-48 * time.Hour)
		}
		ev := store.Event{ID: fmt.Sprintf("e_%d", i), Time: ts, Ref: fmt.Sprintf("journal:entry%02d", i), Source: hostsource.ID(), Fields: map[string]string{"action": "login_failed", "message": "synthetic token " + secret}}
		evs = append(evs, store.HostRecord{Event: ev})
		alerts = append(alerts, store.Alert{ID: fmt.Sprintf("alert_%02d", i), Time: ts, First: ts, Last: ts, Rule: "ssh_test", Title: "Authentication finding", Level: "medium", Count: 1, EventIDs: []string{ev.ID}})
	}
	if _, err := db.CommitHost(t.Context(), state, evs, alerts); err != nil {
		t.Fatal(err)
	}
	db.Close()
	setup := tui.Setup{Task: tui.TaskHostReview, Options: tui.Options{HostAction: "review", HostScope: "user"}}
	if _, err := b.prepareHostReview(t.Context(), setup); !errors.Is(err, tui.ErrHostReviewProvider) {
		t.Fatal(err)
	}
	setup.ProviderID, setup.Model, setup.Key = "openai", "test-model", "fake-key"
	plan, err := b.prepareHostReview(t.Context(), setup)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.Summary, "Newest 25") || !strings.Contains(plan.Summary, "Additional alerts") || strings.Contains(plan.Preview, secret) || strings.Contains(plan.Preview, "fake-key") || len(provider.sent) != 0 {
		t.Fatal(plan.Summary, plan.Preview)
	}
	if _, err := plan.Run(context.Background(), nil); err == nil || len(provider.sent) != 0 {
		t.Fatal("review ran without consent")
	}
	// The existing analysis session is single use; start a fresh preview after
	// intentionally attempting an unconfirmed run.
	plan, err = b.prepareHostReview(t.Context(), setup)
	if err != nil {
		t.Fatal(err)
	}
	plan.Confirm()
	r, err := plan.Run(t.Context(), nil)
	if err != nil || len(provider.sent) != 1 {
		t.Fatal(err, len(provider.sent))
	}
	data, err := os.ReadFile(filepath.Join(r.SavedTo, "host-evidence.json"))
	if err != nil {
		t.Fatal(err)
	}
	var refs struct {
		RunID  string           `json:"run_id"`
		Alerts []hostReviewLink `json:"alerts"`
	}
	if err := json.Unmarshal(data, &refs); err != nil {
		t.Fatal(err)
	}
	if refs.RunID != id || len(refs.Alerts) != 25 || refs.Alerts[0].StoredID != "alert_00" || refs.Alerts[0].Events[0].Ref != "journal:entry00" || strings.Contains(string(data), "alert_27") || !strings.Contains(r.Report, id) {
		t.Fatalf("bad provenance: %s", data)
	}
}
