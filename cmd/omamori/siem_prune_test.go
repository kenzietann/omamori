package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/taskrun"
	"github.com/kenzietann/omamori/internal/tui"
)

func TestSIEMRetentionPreviewAndExplicitApply(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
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
	now := time.Now().UTC()
	b.config.Now = func() time.Time { return now }
	s := store.HostState{RunID: id, Host: "fixture", Source: "fixture", Updated: now}
	if _, err := db.CommitHost(t.Context(), s, []store.HostRecord{{Event: store.Event{ID: "e1", Time: now.Add(-31 * 24 * time.Hour), Source: "native", Ref: "fixture"}}}, nil); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var out, problems bytes.Buffer
	env := environment{stdout: &out, stderr: &problems}
	if code := runSIEMPrune([]string{"--db", cfg.DSN, "--older-than", "30d"}, env); code != exitOK || !strings.Contains(out.String(), "1 events") || !strings.Contains(out.String(), "Preview only") {
		t.Fatal(code, out.String(), problems.String())
	}
	plan, err := b.Prepare(tui.Setup{Task: tui.TaskHostSIEM, Options: tui.Options{HostAction: "retention", HostRetentionAge: "30d", HostRetentionApply: true}})
	if err != nil || plan.ConfirmAction == "" {
		t.Fatal(plan, err)
	}
	if _, err := plan.Run(context.Background(), nil); !errors.Is(err, taskrun.ErrNotConfirmed) {
		t.Fatal(err)
	}
	if _, err := db.GetEvent(t.Context(), id, "e1"); err != nil {
		t.Fatal("unconfirmed action removed record", err)
	}
	plan.Confirm()
	r, err := plan.Run(t.Context(), nil)
	if err != nil || !r.Complete || !strings.Contains(r.Report, "Removed: 1 events") {
		t.Fatal(r, err)
	}
	if _, err := db.GetEvent(t.Context(), id, "e1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	for _, bad := range []string{"0", "0d", "-1h", "nonsense", "999999999999d"} {
		if _, err := retentionAge(bad); err == nil {
			t.Fatal(bad)
		}
	}
	path := filepath.Join(t.TempDir(), "missing.sqlite")
	if code := runSIEMPrune([]string{"--db", path, "--older-than", "2h", "--apply"}, env); code != exitFailed {
		t.Fatal("missing store accepted", code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("missing database created", err)
	}
}

func TestHostStoragePolicyPreviewAndSave(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	ctx := t.Context()
	cfg, err := b.nativeDatabase()
	if err != nil {
		t.Fatal(err)
	}
	id, err := b.nativeRunID()
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	state := store.HostState{RunID: id, Source: "macos", Host: "fixture", Updated: now}
	if _, err := db.CommitHost(ctx, state, []store.HostRecord{
		{Event: store.Event{ID: "old", Source: "macos", Ref: "old", Time: now.Add(-2 * time.Hour)}},
		{Event: store.Event{ID: "recent", Source: "macos", Ref: "recent", Time: now}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	opts := tui.Options{HostAction: "retention", HostRetentionMode: "preview", HostRawAge: "1h", HostRepeatMode: "keep"}
	plan, err := b.Prepare(tui.Setup{Task: tui.TaskHostSIEM, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	plan.Confirm()
	result, err := plan.Run(ctx, nil)
	if err != nil || !result.Complete || !strings.Contains(result.Report, "Normal age limit · 1 eligible events") {
		t.Fatal(result, err)
	}
	if p, err := db.HostRetention(ctx, id); err != nil || p.Enabled {
		t.Fatal(p, err)
	}
	opts.HostRetentionMode = "enable"
	plan, err = b.Prepare(tui.Setup{Task: tui.TaskHostSIEM, Options: opts})
	if err != nil || plan.ConfirmAction == "" {
		t.Fatal(plan, err)
	}
	if _, err = plan.Run(ctx, nil); !errors.Is(err, taskrun.ErrNotConfirmed) {
		t.Fatal(err)
	}
	plan.Confirm()
	result, err = plan.Run(ctx, nil)
	if err != nil || !result.Complete {
		t.Fatal(result, err)
	}
	p, err := db.HostRetention(ctx, id)
	if err != nil || !p.Enabled || p.RawAge != time.Hour || p.GroupMacRepeats {
		t.Fatal(p, err)
	}
	report, err := hostRetentionReport(ctx, cfg.DSN, id)
	if err != nil || !strings.Contains(report, "4.00 GiB active") || !strings.Contains(report, "pending collector poll") {
		t.Fatal(report, err)
	}
	if _, err = db.GetEvent(ctx, id, "old"); err != nil {
		t.Fatal("saving a policy must leave deletion to the collector", err)
	}
}
