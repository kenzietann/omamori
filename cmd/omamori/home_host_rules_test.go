package main

import (
	"errors"
	"github.com/kenzietann/omamori/internal/store"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/hostsiem"
	"github.com/kenzietann/omamori/internal/hostsource"
	"github.com/kenzietann/omamori/internal/tui"
)

const hostRuleFixture = `title: Demo service check
name: demo_service_action
level: low
detection:
  selected: {action: demo_service_action}
  condition: selected
tests:
  - name: matches
    events: [{action: demo_service_action}]
    expect: {alerts: 1}
  - name: quiet
    events: [{action: login}]
    expect: {alerts: 0}
`

func TestHostRuleApprovalInstallsReviewedBytes(t *testing.T) {
	b := homeBackend(t, "", nil)
	cfg, err := b.nativeDatabase()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "rule.yml")
	if err := os.WriteFile(path, []byte(hostRuleFixture), 0600); err != nil {
		t.Fatal(err)
	}
	setup := tui.Setup{Task: tui.TaskHostRules, Options: tui.Options{HostRuleAction: "enable", HostRuleFile: path}}
	plan, err := b.Prepare(setup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Run(t.Context(), nil); err == nil {
		t.Fatal("unconfirmed installation")
	}
	if _, err := os.Stat(cfg.DSN + ".host-rules.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preview changed profile", err)
	}
	if err := os.WriteFile(path, []byte("invalid replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	plan.Confirm()
	res, err := plan.Run(t.Context(), nil)
	if err != nil || !res.Complete {
		t.Fatal(res, err)
	}
	known, err := hostsiem.LoadProfile(cfg.DSN, hostsource.ID())
	if err != nil || len(known.Local) != 1 || known.Local[0].Name != "demo_service_action" {
		t.Fatal(known.Local, err)
	}
	off := tui.Setup{Task: tui.TaskHostRules, Options: tui.Options{HostRuleAction: "disable", HostRuleName: "demo_service_action"}}
	stale, err := b.Prepare(off)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = runPlan(t, b, off)
	if err := os.WriteFile(path, []byte(strings.Replace(hostRuleFixture, "level: low", "level: high", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	_, _ = runPlan(t, b, setup)
	stale.Confirm()
	if _, err := stale.Run(t.Context(), nil); err == nil {
		t.Fatal("a newer rule was removed with stale approval")
	}
	if err := os.WriteFile(path, []byte(strings.Replace(hostRuleFixture, "expect: {alerts: 0}", "expect: {alerts: 1}", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Prepare(setup); err == nil {
		t.Fatal("untested or broken rule accepted")
	}
}

func TestHostAwareEntryWithNoEvidenceAndManualFolderChange(t *testing.T) {
	tmp := t.TempDir()
	for _, args := range [][]string{nil, {"ui"}} {
		var opened bool
		env := environment{keyboard: true, lookupEnv: func(string) string { return "" }, stdout: io.Discard, stderr: io.Discard, home: homeAt(tmp), openScreen: func(m tui.Model) error {
			opened = true
			if !strings.Contains(m.View(), "Host SIEM") {
				t.Fatal(m.View())
			}
			return nil
		}}
		if rc := run(args, env); rc != exitOK || !opened {
			t.Fatal(args, rc)
		}
	}
	b := homeBackend(t, "", nil)
	next, resolved, err := b.WithEvidenceFolder(tmp)
	if err != nil || resolved == "" || next.(backend).config.Target != resolved || b.config.Target != "" {
		t.Fatal(resolved, err)
	}
}

func TestHostOverviewOnlyReadsExistingNativeState(t *testing.T) {
	b := homeBackend(t, "", nil)
	cfg, err := b.nativeDatabase()
	if err != nil {
		t.Fatal(err)
	}
	empty := b.HostOverview(t.Context())
	if !strings.Contains(empty, "Host SIEM") {
		t.Fatal(empty)
	}
	if _, err := os.Stat(cfg.DSN); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("overview created database before setup")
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
	_, err = db.CommitHost(t.Context(), store.HostState{RunID: id, Host: "fixture", Source: hostsource.ID(), Updated: now, State: "ready", RuleCount: 9}, []store.HostRecord{{Event: store.Event{ID: "event01", Time: now, Ref: "fixture:1", Source: hostsource.ID()}}}, nil)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	got := b.HostOverview(t.Context())
	if !strings.Contains(got, "1 event") || !strings.Contains(got, "9 rules") || !strings.Contains(got, "last event") {
		t.Fatal(got)
	}
}
