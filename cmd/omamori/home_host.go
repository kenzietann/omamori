package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/hostservice"
	"github.com/kenzietann/omamori/internal/hostsiem"
	"github.com/kenzietann/omamori/internal/hostsource"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
	"github.com/kenzietann/omamori/internal/watchconfig"
)

func (b backend) WithEvidenceFolder(input string) (tui.Backend, string, error) {
	name, err := b.expandPath(input)
	if err != nil {
		return b, "", err
	}
	name, err = filepath.EvalSymlinks(name)
	if err != nil {
		return b, "", errors.New("choose an existing evidence folder")
	}
	info, err := os.Stat(name)
	if err != nil || !info.IsDir() {
		return b, "", errors.New("choose an existing evidence folder")
	}
	b.config.Target = name
	b.log = ""
	b.recording = nil
	return b, name, nil
}

func (b backend) nativeDatabase() (store.Config, error) {
	cfg, err := (storageFlags{}).config(b.storageEnv())
	if err != nil {
		return cfg, err
	}
	if cfg.Driver != "sqlite" {
		return store.Config{}, errors.New("the native collector uses local SQLite. Select SQLite or pass --db to the collector")
	}
	return cfg, nil
}
func (b backend) nativeRunID() (string, error) {
	name, err := os.Hostname()
	if err != nil || name == "" {
		return "", errors.New("could not determine this host’s name")
	}
	return store.HostRunID(name, hostsource.ID()), nil
}

const nativeEmpty = "No native evidence has been collected for this host in the selected database. Open Host SIEM → Set up native collection."

func (b backend) nativeRows(ctx context.Context, cfg store.Config, kind string) (string, error) {
	if kind != "events" && kind != "alerts" {
		return "", errors.New("choose events or alerts")
	}
	if _, err := os.Stat(cfg.DSN); errors.Is(err, os.ErrNotExist) {
		return nativeEmpty + "\n", nil
	} else if err != nil {
		return "", errors.New("cannot read the native store")
	}
	db, err := store.OpenReadOnlySQLite(ctx, cfg.DSN)
	if err != nil {
		return "", err
	}
	defer db.Close()
	id, err := b.nativeRunID()
	if err != nil {
		return "", err
	}
	if _, err = db.GetRun(ctx, id); errors.Is(err, store.ErrNotFound) {
		return nativeEmpty + "\n", nil
	} else if err != nil {
		return "", err
	}
	result, err := runHuntPage(ctx, db, kind, store.Query{RunID: id}, 0, time.Time{}, 1, "Hunt stored evidence")
	return "# Native host " + kind + "\n\n" + strings.TrimPrefix(result.Report, "# Hunt results\n\n") + "\n\nUse Hunts with run ID " + id + " to page or filter this stream.\n", err
}

func (b backend) prepareHost(options tui.Options) (tui.Plan, error) {
	cfg, err := b.nativeDatabase()
	if err != nil {
		return tui.Plan{}, err
	}
	action := options.HostAction
	if action == "" {
		action = "status"
	}
	if action == "retention" {
		if options.HostRetentionMode == "manual" || options.HostRetentionMode == "" && (options.HostRetentionApply || options.HostRetentionAge != "") {
			return b.prepareHostPrune(cfg, options.HostRetentionAge, options.HostRetentionApply)
		}
		return b.prepareHostRetention(cfg, options.HostRetentionMode, options.HostRawAge, options.HostRepeatMode)
	}
	scope := options.HostScope
	if scope == "" || scope == "auto" {
		scope, err = hostservice.InstalledScope(cfg.DSN)
		if err != nil {
			return tui.Plan{}, err
		}
		if scope == "" {
			scope = "user"
			if os.Geteuid() == 0 {
				scope = "system"
			}
		}
	}
	if action == "events" || action == "alerts" {
		return localHomePlan("Recent host "+action, "Read the newest 25 native "+action+" from "+cfg.DSN+".", func(ctx context.Context) (tui.Result, error) {
			report, err := b.nativeRows(ctx, cfg, action)
			return tui.Result{Report: report, Complete: err == nil}, err
		}), nil
	}
	manager, err := hostservice.New(scope, cfg.DSN)
	if err != nil {
		return tui.Plan{}, err
	}
	if action != "setup" {
		if _, err := os.Lstat(manager.Layout.Unit); err == nil {
			registered, err := hostservice.New(scope, "")
			if err != nil {
				return tui.Plan{}, err
			}
			manager = registered
		}
	}
	layout := manager.Layout
	if b.config.Target != "" && (action == "start" || action == "setup") {
		if err := checkStoreLocation(store.Config{Driver: "sqlite", DSN: layout.Database}, []string{b.config.Target}); err != nil {
			return tui.Plan{}, err
		}
	}
	summary := fmt.Sprintf("Service scope: %s · %s\nService account: %s\nSQLite store: %s\nDefinition: %s", scope, layout.StartMode, layout.Owner, layout.Database, layout.Unit)
	labels := map[string]string{"status": "Host SIEM status", "setup": "Set up native collection", "start": "Start native collection", "stop": "Stop native collection", "uninstall": "Remove native collector service"}
	title, ok := labels[action]
	if !ok {
		return tui.Plan{}, errors.New("choose a Host SIEM action")
	}
	switch action {
	case "setup":
		summary += "\nInstall or update the managed binary at " + layout.Binary + " and start collection. Native telemetry will be stored locally while the TUI is closed."
	case "stop":
		summary += "\nStop collecting until the service is started again. Saved evidence stays searchable."
	case "uninstall":
		summary += "\nStop the collector, remove its managed executable and OS service definition, and retain the database and cases."
	case "start":
		summary += "\nStart the installed service and resume its last committed checkpoint."
	case "status":
		summary += "\nInspect the native source, service and last committed heartbeat."
	}
	watchSends := false
	if action == "setup" || action == "start" {
		w, err := watchconfig.Load(layout.Database)
		switch {
		case err != nil:
			summary += "\nAI monitor settings need attention. The collector can still record native evidence."
		case !w.Enabled:
			summary += "\nAI monitor is paused. The collector will continue evaluating local rules."
		default:
			summary += fmt.Sprintf("\nContinuous AI: %s / %s, up to %d model calls per hour and %d combined tokens per UTC day. Findings and cited evidence go to the local inbox.", w.Provider, w.Model, w.MaxPerHour, w.MaxTokensPerDay)
		}
		if err == nil {
			watchSends = w.Enabled && w.Provider != "ollama" || w.WebhookHost != ""
			if w.WebhookHost != "" {
				summary += "\nGeneric notification destination: " + w.WebhookHost
			}
		}
	}
	plan := homePlan(title, summary, func(ctx context.Context, step func(string)) (tui.Result, error) {
		ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		if step == nil {
			step = func(string) {}
		}
		if action != "status" {
			op := action
			if op == "setup" {
				op = "install"
			}
			if err := manager.Apply(ctx, op, step); err != nil {
				return tui.Result{}, err
			}
		}
		step("Reading service state and source visibility")
		status, supervisorErr := manager.Status(ctx)
		if supervisorErr != nil {
			status.State = "unavailable"
			status.Detail = supervisorErr.Error()
		}
		src := hostsource.Discover(ctx)
		var report strings.Builder
		fmt.Fprintf(&report, "# Host SIEM\n\nService: %s · %s scope · %s\nAutomatic startup enabled: %t\nAccount: %s\nService database: %s\nSource probe from this session: %s · %s\n%s\n", status.State, scope, status.StartMode, status.Enabled, status.Owner, status.Database, src.Name, src.State, src.Detail)
		if status.Detail != "" {
			fmt.Fprintln(&report, "Supervisor detail: "+singleLine(status.Detail))
		}
		profile, err := hostsiem.LoadProfile(status.Database, src.ID)
		if err == nil {
			fmt.Fprintf(&report, "\nConfigured rules: %d, including correlation inputs · profile SHA-256 %s\n", len(profile.Set.Rules()), profile.Revision)
			for _, r := range profile.Set.Rules() {
				fmt.Fprintln(&report, "  "+singleLine(exportText("", r.Title)))
			}
		} else {
			fmt.Fprintln(&report, "Configured rules could not be validated. Inspect Host detection rules.")
		}
		if supervisorErr == nil && !status.Installed {
			report.WriteString("\nTo enable collection, choose Set up native collection and review its startup scope.\n")
		}
		if status.Database != cfg.DSN {
			report.WriteString("\nHunt currently points to another SQLite file. Select the service database with OMAMORI_DB_DSN for this session.\n")
		}
		if action == "setup" || action == "start" {
			if status.Running {
				fmt.Fprintln(&report, "\nOpen Recent host events to check collection, or use Hunts to filter this host’s evidence.")
			} else {
				fmt.Fprintln(&report, "\nService setup returned, but the supervisor has not reported a running collector. Check status again and inspect the service if it stays stopped.")
			}
		}
		healthCfg := store.Config{Driver: "sqlite", DSN: status.Database}
		if err := b.appendHostHealth(ctx, &report, healthCfg, status.Running); err != nil {
			return tui.Result{Report: report.String()}, err
		}
		return tui.Result{Complete: supervisorErr == nil && ((action != "setup" && action != "start") || status.Running), Report: report.String()}, nil
	})
	plan.ConsentText = "Use the native source and OS service manager on this computer."
	if watchSends {
		plan.Local = false
		plan.ConsentText = "Start native monitoring with the previously authorized AI or notification destination shown in the preview."
	}

	if action == "uninstall" {
		plan.ConfirmAction = "remove collector service"
	}
	return plan, nil
}

func (b backend) appendHostHealth(ctx context.Context, out *strings.Builder, cfg store.Config, running bool) error {
	if _, err := os.Stat(cfg.DSN); errors.Is(err, os.ErrNotExist) {
		out.WriteString("\nWaiting for the first collector checkpoint.\n")
		return nil
	} else if err != nil {
		return err
	}
	db, err := store.OpenReadOnlySQLite(ctx, cfg.DSN)
	if err != nil {
		return err
	}
	defer db.Close()
	id, err := b.nativeRunID()
	if err != nil {
		return err
	}
	// A v1/v2 store can be inspected before installing a collector or migrating it.
	if _, err := db.GetRun(ctx, id); errors.Is(err, store.ErrNotFound) {
		out.WriteString("\nNo native run for this host yet.\n")
		return nil
	} else if err != nil {
		return err
	}
	s, err := db.HostState(ctx, id)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\n## Last collector report\n%s\n%s\n", hostsiem.Summary(s), s.Detail)
	if usage, err := hostsiem.ReadStorageUsage(ctx, db, cfg.DSN); err == nil {
		fmt.Fprintf(out, "Storage · %.2f / 4.00 GiB active · open Storage & retention to manage cleanup\n", gib(usage.UsedBytes()))
	}
	if s.RuleRevision != "" {
		fmt.Fprintf(out, "Applied rules: %d · profile SHA-256 %s\n", s.RuleCount, s.RuleRevision)
	}
	if running && time.Since(s.Updated) > 90*time.Second {
		out.WriteString("Heartbeat overdue. Inspect the service and its journal for a collection or storage error.\n")
	}
	return nil
}

// HostOverview is a short, read-only snapshot for the workspace landing screen.
// It never probes private log records, starts a service, or creates a store.
func (b backend) HostOverview(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cfg, err := b.nativeDatabase()
	if err != nil {
		return "Host SIEM · select a local SQLite database for native collection"
	}
	scope, _ := hostservice.InstalledScope(cfg.DSN)
	if scope == "" {
		scope = "user"
		if os.Geteuid() == 0 {
			scope = "system"
		}
	}
	serviceState := ""
	if m, err := hostservice.New(scope, cfg.DSN); err == nil {
		status, err := m.Status(ctx)
		if status.Installed && filepath.Clean(status.Database) == filepath.Clean(cfg.DSN) {
			serviceState = status.State
			if err != nil {
				serviceState = "supervisor unavailable"
			}
		}
	}
	first := "Host collection · open Host SIEM to set up"
	if serviceState != "" {
		first = "Host collection · " + serviceState + " · awaiting first checkpoint"
	}
	db, err := store.OpenReadOnlySQLite(ctx, cfg.DSN)
	if errors.Is(err, os.ErrNotExist) {
		return first
	}
	if err != nil {
		return "Host collection · status unavailable; inspect Host SIEM"
	}
	defer db.Close()
	id, err := b.nativeRunID()
	if err != nil {
		return "Host collection · host identity unavailable"
	}
	if _, err = db.GetRun(ctx, id); errors.Is(err, store.ErrNotFound) {
		return first
	} else if err != nil {
		return "Host collection · cannot read run metadata"
	}
	state, err := db.HostState(ctx, id)
	if err != nil {
		return "Host collection · cannot read checkpoint"
	}
	label := "last batch"
	if serviceState != "" {
		label = serviceState
	}
	if state.State == "paused" || state.State == "limited" {
		label += " (" + state.State + ")"
	}
	if (serviceState == "running" || serviceState == "active") && time.Since(state.Updated) > 90*time.Second {
		label += " (stale heartbeat)"
	}
	line := fmt.Sprintf("%s · %s · %d events · %d alerts · %d rules", state.Source, label, state.Events, state.Alerts, state.RuleCount)
	if !state.LastEvent.IsZero() {
		line += " · last event " + state.LastEvent.UTC().Format(time.RFC3339)
	}
	if state.Gaps > 0 {
		line += fmt.Sprintf(" · %d possible gaps", state.Gaps)
	}
	return line
}
