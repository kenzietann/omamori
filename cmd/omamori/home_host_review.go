package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/analysisrun"
	"github.com/kenzietann/omamori/internal/analyst"
	"github.com/kenzietann/omamori/internal/detect"
	"github.com/kenzietann/omamori/internal/event"
	"github.com/kenzietann/omamori/internal/hostsiem"
	"github.com/kenzietann/omamori/internal/hostsource"
	"github.com/kenzietann/omamori/internal/rules"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
)

const hostReviewLimit = 25

// This review reads the immutable alerts and their linked observations. It never
// replays current rules over a partial window to reconstruct a past finding.
func (b backend) prepareHostReview(ctx context.Context, setup tui.Setup) (tui.Plan, error) {
	if setup.Replay || setup.Options.Recording != "" || setup.Options.Store {
		return tui.Plan{}, errors.New("native review uses the local host store and a confirmed provider request")
	}
	cfg, err := b.nativeDatabase()
	if err != nil {
		return tui.Plan{}, err
	}
	runID, err := b.nativeRunID()
	if err != nil {
		return tui.Plan{}, err
	}
	db, err := store.OpenReadOnlySQLite(ctx, cfg.DSN)
	if errors.Is(err, os.ErrNotExist) {
		return quietHostReview(nativeEmpty), nil
	}
	if err != nil {
		return tui.Plan{}, err
	}
	defer db.Close()
	run, err := db.GetRun(ctx, runID)
	if errors.Is(err, store.ErrNotFound) {
		return quietHostReview(nativeEmpty), nil
	}
	if err != nil {
		return tui.Plan{}, err
	}
	if run.Mode != store.HostMode {
		return tui.Plan{}, errors.New("the selected run is not native host telemetry")
	}
	state, err := db.HostState(ctx, runID)
	if err != nil {
		return tui.Plan{}, err
	}
	now, _, _ := b.readTime()
	from := now.Add(-24 * time.Hour)
	stored, err := db.SearchAlerts(ctx, store.Query{RunID: runID, From: from, To: now, Limit: hostReviewLimit + 1})
	if err != nil {
		return tui.Plan{}, err
	}
	coverage := fmt.Sprintf("Collector state %s · last heartbeat %s · cumulative skipped %d, gaps %d, limited detection windows %d.", singleLine(state.State), state.Updated.UTC().Format(time.RFC3339), state.Skipped, state.Gaps, state.LimitedWindows)
	window := fmt.Sprintf("%s through %s UTC", from.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	if len(stored) == 0 {
		return quietHostReview("No stored native alerts in the last 24 hours.\n" + window + "\n" + coverage), nil
	}
	if setup.ProviderID == "" {
		return tui.Plan{}, tui.ErrHostReviewProvider
	}
	more := len(stored) > hostReviewLimit
	stored = stored[:min(len(stored), hostReviewLimit)]
	set, err := rules.NativeHost(hostsource.ID())
	if err != nil {
		return tui.Plan{}, err
	}
	outcome := detect.Outcome{RulesFrom: "distinct stored rules represented in the selected host alerts", Made: now, Location: time.UTC, Host: state.Host}
	known := make(map[string]*rules.Rule)
	for _, rule := range set.Rules() {
		known[rule.Name] = rule
	}
	represented := make(map[string]bool)
	refs := make(map[*rules.Alert]hostReviewLink)
	cache := make(map[string]event.Event)
	for _, s := range stored {
		alert, link, err := restoreHostAlert(ctx, db, runID, s, known, cache)
		if err != nil {
			return tui.Plan{}, err
		}
		outcome.Result.Alerts = append(outcome.Result.Alerts, alert)
		refs[alert] = link
		represented[s.Rule] = true
	}
	outcome.Rules = len(represented)
	for _, id := range slices.Sorted(maps.Keys(cache)) {
		outcome.Intake.Events = append(outcome.Intake.Events, cache[id])
	}
	event.Sort(outcome.Intake.Events)
	summary := fmt.Sprintf("Newest %d stored native alerts in the last 24 hours. The review samples up to %d linked events per alert. The provider preview may omit trailing alerts to fit the request size limit.", len(stored), analyst.MaxEvidence)
	if more {
		summary += " Additional alerts in this window were excluded."
	}
	var report strings.Builder
	fmt.Fprintf(&report, "# Native host alert review\n\n%s\n%s\n%s\n\nStored run: %s\n", summary, window, coverage, runID)
	var links []hostReviewLink
	for i, a := range outcome.Active() {
		link := refs[a]
		link.ReviewID = fmt.Sprintf("a%d", i+1)
		fmt.Fprintf(&report, "\n## %s · %s\nStored alert: %s\n%d contributing observations; %d of %d stored evidence links sampled.\n", link.ReviewID, exportText("", a.Rule.Title), link.StoredID, a.Count, len(link.Events), link.Available)
		for j, e := range link.Events {
			fmt.Fprintf(&report, "- %s_e%d · %s · %s\n", link.ReviewID, j+1, e.ID, e.Ref)
		}
		links = append(links, link)
	}
	provenance, err := json.MarshalIndent(struct {
		RunID  string           `json:"run_id"`
		Alerts []hostReviewLink `json:"alerts"`
	}{runID, links}, "", "  ")
	if err != nil {
		return tui.Plan{}, err
	}
	base := analysisrun.Base{Report: report.String(), Prefix: "host-review", Files: map[string]string{"host-evidence.json": string(provenance) + "\n"}}
	// Only the local store supplies this review, regardless of which evidence
	// folder the operator selected for other workflows.
	b.config.Target = cfg.DSN
	return b.prepareReview(ctx, setup, outcome, base, []string{cfg.DSN}, "Host alerts", "\n"+summary+"\n"+coverage)
}

type hostReviewEvent struct {
	ID  string `json:"event_id"`
	Ref string `json:"source_ref"`
}
type hostReviewLink struct {
	Rule       string            `json:"rule"`
	RuleDigest string            `json:"rule_sha256,omitempty"`
	ReviewID   string            `json:"review_alert_id"`
	StoredID   string            `json:"stored_alert_id"`
	Available  int               `json:"stored_evidence_links"`
	Events     []hostReviewEvent `json:"events"`
}

func restoreHostAlert(ctx context.Context, db *store.DB, runID string, s store.Alert, known map[string]*rules.Rule, cache map[string]event.Event) (*rules.Alert, hostReviewLink, error) {
	var meta hostsiem.AlertDetails
	if len(s.Payload) > 0 {
		if err := json.Unmarshal(s.Payload, &meta); err != nil {
			return nil, hostReviewLink{}, errors.New("the stored alert metadata could not be read")
		}
	}
	rule := rules.Rule{SourceDigest: meta.RuleSHA256, Name: s.Rule, Title: s.Title, Level: s.Level, ID: meta.RuleID, Description: meta.Description, Tags: meta.Tags}
	if registered := known[s.Rule]; registered != nil && rule.ID == "" {
		rule.ID = registered.ID
	}
	alert := &rules.Alert{Rule: &rule, Count: s.Count, First: s.First, Last: s.Last, Time: s.Time, Values: meta.Values}
	for _, key := range slices.Sorted(maps.Keys(s.Group)) {
		alert.Group = append(alert.Group, rules.Pair{Field: key, Value: s.Group[key]})
	}
	link := hostReviewLink{Rule: s.Rule, RuleDigest: meta.RuleSHA256, StoredID: s.ID, Available: len(s.EventIDs)}
	// Spread the sample across the retained evidence, preserving the final event
	// of a sequence. This is the same selection the checked analyst uses.
	if len(s.EventIDs) == 0 {
		return nil, link, errors.New("a native alert has no linked evidence")
	}
	for _, id := range analyst.SampleEvidence(s.EventIDs) {
		e, ok := cache[id]
		if !ok {
			row, err := db.GetEvent(ctx, runID, id)
			if err != nil {
				return nil, link, fmt.Errorf("a linked observation of native alert %s could not be read: %w", s.ID, err)
			}
			e = event.Event{Time: row.Time, Source: row.Source, Ref: row.Ref, Fields: row.Fields}
			cache[id] = e
		}
		link.Events = append(link.Events, hostReviewEvent{ID: id, Ref: exportText("", e.Ref)})
		alert.Events = append(alert.Events, e)
	}
	return alert, link, nil
}

func quietHostReview(summary string) tui.Plan {
	plan := localHomePlan("Review host alerts", summary, func(ctx context.Context) (tui.Result, error) {
		return tui.Result{Report: summary, Complete: true}, ctx.Err()
	})
	plan.ConsentText = "Display the local collector summary. No AI request is needed."
	return plan
}
