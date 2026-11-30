package main

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/store"
)

func TestMonitorHomeInboxAndCaseHandoff(t *testing.T) {
	b := homeBackend(t, "", nil)
	cfg, err := b.nativeDatabase()
	if err != nil {
		t.Fatal(err)
	}
	view, err := b.HostMonitor(t.Context(), 0)
	if err != nil || view.Provider != "ollama" || view.State != "Awaiting collector" {
		t.Fatal(view, err)
	}
	if _, err := os.Stat(cfg.DSN); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("home preview created a store")
	}
	id, err := b.nativeRunID()
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a := store.Alert{ID: "rule_test", Level: "high", Title: "Synthetic alert", Rule: "fixture", EventIDs: []string{"e1"}, Count: 1, Time: now, First: now, Last: now}
	_, err = db.CommitHost(t.Context(), store.HostState{RunID: id, Source: "macos", Host: "fixture", Updated: now}, []store.HostRecord{{Event: store.Event{ID: "e1", Source: "macos", Ref: "unified:example", Time: now, Fields: map[string]string{"action": "demo"}}}}, []store.Alert{a})
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	view, err = b.HostMonitor(t.Context(), 0)
	if err != nil || view.Unread != 1 || view.Pending != 1 || len(view.Findings) != 0 {
		t.Fatal(view, err)
	}
	view, err = b.HostMonitor(t.Context(), 1)
	if err != nil || len(view.Findings) != 1 || view.Findings[0].Origin != "Rule match" || view.Findings[0].RunID != id || view.Findings[0].Evidence[0].Ref != "unified:example" {
		t.Fatal(view, err)
	}
	if err := b.AcknowledgeHostFinding(t.Context(), a.ID); err != nil {
		t.Fatal(err)
	}
	txt, err := b.monitorText(t.Context(), cfg, true)
	if err != nil || !strings.Contains(txt, "unread findings: 0") || !strings.Contains(txt, "Synthetic alert") {
		t.Fatal(txt, err)
	}
}
