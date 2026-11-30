package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/aiwatch"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
	"github.com/kenzietann/omamori/internal/watchconfig"
)

const monitorPageSize = 10

// A zero page reads home status only. A positive page adds bounded evidence for
// the analyst inbox. Reading either never creates/migrates the DB, acknowledges
// a finding, contacts a model, or submits a notification.
func (b backend) HostMonitor(ctx context.Context, page int) (tui.MonitorSnapshot, error) {
	cfg, err := b.nativeDatabase()
	if err != nil {
		return tui.MonitorSnapshot{}, err
	}
	return b.monitorAt(ctx, cfg, page)
}

func (b backend) monitorAt(ctx context.Context, cfg store.Config, page int) (tui.MonitorSnapshot, error) {
	var view tui.MonitorSnapshot
	if page < 0 || page > 100001 {
		return view, store.ErrInvalid
	}
	settings, settingsErr := watchconfig.Load(cfg.DSN)
	if settingsErr == nil {
		view.Provider, view.Model = settings.Provider, settings.Model
	}
	db, err := store.OpenReadOnlySQLite(ctx, cfg.DSN)
	if errors.Is(err, os.ErrNotExist) {
		view.State = "Awaiting collector"
		view.Detail = "Set up Host SIEM. Continuous local AI review is enabled by default."
		return view, nil
	}
	if err != nil {
		return view, err
	}
	defer db.Close()
	ready, err := db.AISchemaReady(ctx)
	if err != nil {
		return view, err
	}
	if !ready {
		view.State = "Upgrade collector"
		view.Detail = "Open Host SIEM → Set up native collection to update the installed service with the AI monitor."
		return view, nil
	}
	id, err := b.nativeRunID()
	if err != nil {
		return view, err
	}
	s, err := db.AIState(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		view.State = "Awaiting collector"
		view.Detail = "Waiting for the AI-enabled collector. If native events are arriving, update the managed binary under Host SIEM → Set up native collection."
		return view, nil
	}
	if err != nil {
		return view, err
	}
	view.State, view.Detail = s.State, s.Detail
	if s.Provider == view.Provider && s.Model != "" && settings.Model == "auto" {
		view.Model = s.Model
	}
	if settingsErr != nil {
		view.State = "Needs setup"
		view.Detail = "The service settings could not be read. Open AI monitor settings."
	} else if !settings.Enabled {
		view.State = "Paused"
		view.Detail = "Automatic model reviews are paused. Stored evidence and the alert inbox remain available."
	} else if s.PolicyRevision != settings.Revision || s.Provider != "" && (s.Provider != settings.Provider || settings.Model != "auto" && s.Model != settings.Model) {
		view.State, view.Detail = "Applying settings", "Waiting for the worker to apply this provider and policy."
	} else if !s.Updated.IsZero() && time.Since(s.Updated) > 4*time.Minute {
		view.State = "Stale heartbeat"
		view.Detail = "The AI worker has not reported recently. Inspect Host SIEM service status. Last state: " + s.State + "."
	}
	host, hostErr := db.HostState(ctx, id)
	if hostErr != nil {
		return view, hostErr
	}
	switch {
	case time.Since(host.Updated) > 90*time.Second:
		view.Detail += "\nNative collection heartbeat is overdue. Check Host SIEM for current service status."
		if view.State == "Monitoring" || view.State == "Waiting for telemetry" {
			view.State = "Intake heartbeat overdue"
		}
	case host.State == "paused" || host.State == "limited":
		view.Detail += "\nNative collection: " + host.State + " · " + singleLine(host.Detail)
		if host.State == "paused" && (view.State == "Monitoring" || view.State == "Waiting for telemetry") {
			view.State = "Native intake paused"
		}
	}
	view.Pending, err = db.AIQueueDepth(ctx, id, s.Cursor)
	if err != nil {
		return view, err
	}
	view.Detail += fmt.Sprintf("\nIndividually reviewed %d new records in %d windows · %d outside individual samples · %d AI findings · %d failed reviews.", s.Reviewed, s.Windows, s.Unreviewed, s.Findings, s.Failed)
	budgetReady, err := db.AIBudgetReady(ctx)
	if err != nil {
		return view, err
	}
	if budgetReady && settingsErr == nil {
		day, err := db.AIDailyUsage(ctx, time.Now())
		if err != nil {
			return view, err
		}
		view.Detail += fmt.Sprintf("\nAutomatic AI budget · %s UTC · %d of %d tokens used or reserved · %d remaining", day.Day, day.Charged(), settings.MaxTokensPerDay, max(0, int64(settings.MaxTokensPerDay)-day.Charged()))
		view.Detail += fmt.Sprintf("\n%d measured input + %d output · %d reserved in flight · %d held for unreported usage · %d requests", day.Input, day.Output, day.Pending, day.Unknown, day.Calls)
		view.Detail += fmt.Sprintf("\n%d records in %d local-only windows · %d scheduled audits · %d signal reviews · %d workflow reviews", s.LocalRecords, s.LocalWindows, s.AuditReviews, s.SignalReviews, s.WorkflowReviews)
	} else if !budgetReady {
		view.Detail += "\nUpdate the installed collector under Host SIEM to enable adaptive review and daily token accounting."
	}
	if budgetReady && page > 0 {
		work, err := db.WorkflowCounts(ctx)
		if err != nil {
			return view, err
		}
		view.Detail += fmt.Sprintf("\nWorkflow queue · %d pending · %d individually reviewed · %d repeats grouped locally · %d skipped or expired", work.Pending, work.Reviewed, work.Grouped, work.Skipped)
	}
	if s.Windowed > 0 {
		view.Detail += fmt.Sprintf("\nLocal behavior counts covered %d new records in completed windows.", s.Windowed)
	}
	if head, e := db.AIHead(ctx, id, s.Cursor); e == nil && head-s.Cursor > view.Pending {
		view.Detail += fmt.Sprintf("\n%d older ordinals are outside the retained review queue.", head-s.Cursor-view.Pending)
	}
	if s.EvidenceExpired > 0 {
		view.Detail += fmt.Sprintf("\n%d model findings lost cited evidence to retention before they could be filed.", s.EvidenceExpired)
	}

	if !s.LastLocalCheck.IsZero() {
		view.Detail += "\nLast local activity check: " + s.LastLocalCheck.UTC().Format(time.RFC3339)
	}
	if !s.LastReview.IsZero() {
		view.Detail += "\nLast completed review: " + s.LastReview.UTC().Format(time.RFC3339)
	}
	if s.RetryAt.After(time.Now()) {
		view.Detail += "\nNext retry: " + s.RetryAt.UTC().Format(time.RFC3339)
	}
	if page == 0 {
		view.Unread, err = db.AIUnread(ctx, id)
		return view, err
	}
	entries, unread, err := db.AIInbox(ctx, id, monitorPageSize+1, (page-1)*monitorPageSize)
	if err != nil {
		return view, err
	}
	view.Unread, view.More = unread, len(entries) > monitorPageSize
	for _, entry := range entries[:min(len(entries), monitorPageSize)] {
		a := entry.Alert
		origin := "Rule match"
		if entry.Origin == "workflow" {
			origin = "AI workflow triage"
		}
		if entry.Origin == "ai" {
			origin = "AI hypothesis"
		}
		f := tui.MonitorFinding{RunID: a.RunID, ID: a.ID, Origin: origin, Severity: a.Level, Title: singleLine(a.Title), Reason: entry.Reason, Provider: entry.Provider, Model: entry.Model, Created: entry.Created, Acknowledged: entry.Acknowledged, Delivery: entry.Delivery}
		if entry.Origin == "rule" {
			f.Reason = "Native detection rule " + a.Rule + " matched its evidence."
		}
		// Display exactly the checked fields selected by the model when available.
		var payload struct {
			Finding aiwatch.Finding `json:"finding"`
		}
		if (entry.Origin == "ai" || entry.Origin == "workflow") && len(a.Payload) > 0 {
			_ = json.Unmarshal(a.Payload, &payload)
		}
		quotes := map[string][]string{}
		for _, q := range payload.Finding.Evidence {
			quotes[q.EventID] = append(quotes[q.EventID], singleLine(q.Field)+"="+singleLine(q.Value))
		}
		for _, eid := range a.EventIDs[:min(len(a.EventIDs), 8)] {
			ev, err := db.GetEvent(ctx, a.RunID, eid)
			if err != nil {
				return view, err
			}
			if entry.Origin == "workflow" && ev.Source == "workflow-reference" {
				sourceRun, sourceEvent := ev.Fields["source_run_id"], ev.Fields["source_event_id"]
				source, err := db.GetEvent(ctx, sourceRun, sourceEvent)
				if err == nil {
					source.Ref = sourceRun + "/" + sourceEvent + " · " + source.Ref
					ev = source
				} else if !errors.Is(err, store.ErrNotFound) {
					return view, err
				}
			}
			summary := strings.Join(quotes[ev.ID], " · ")
			if summary == "" {
				summary = evidenceFields(huntFields(ev.Fields, ""))
			}
			f.Evidence = append(f.Evidence, tui.MonitorEvidence{ID: ev.ID, Source: ev.Source, Ref: ev.Ref, Summary: summary})
		}
		view.Findings = append(view.Findings, f)
	}
	return view, nil
}
func (b backend) AcknowledgeHostFinding(ctx context.Context, alert string) error {
	cfg, err := b.nativeDatabase()
	if err != nil {
		return err
	}
	id, err := b.nativeRunID()
	if err != nil {
		return err
	}
	if _, err := os.Stat(cfg.DSN); err != nil {
		return err
	}
	db, err := store.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.AcknowledgeAI(ctx, id, alert)
}
func (b backend) monitorText(ctx context.Context, cfg store.Config, inbox bool) (string, error) {
	page := 0
	if inbox {
		page = 1
	}
	s, err := b.monitorAt(ctx, cfg, page)
	if err != nil {
		return "", err
	}
	var report strings.Builder
	fmt.Fprintf(&report, "AI monitor: %s\nProvider: %s · model: %s\nPending records: %d · unread findings: %d\n%s\n", s.State, s.Provider, s.Model, s.Pending, s.Unread, s.Detail)
	for _, f := range s.Findings {
		fmt.Fprintf(&report, "\n[%s] %s · %s\n%s\n  %s/%s\n", f.Severity, f.Origin, f.Title, f.Reason, f.RunID, f.ID)
	}
	return report.String(), nil
}
