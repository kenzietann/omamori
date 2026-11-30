// Package hostsiem feeds native host evidence into Omamori's event, alert and case store.
package hostsiem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/kenzietann/omamori/internal/event"
	"github.com/kenzietann/omamori/internal/hostsource"
	"github.com/kenzietann/omamori/internal/rules"
	"github.com/kenzietann/omamori/internal/runstore"
	"github.com/kenzietann/omamori/internal/store"
)

const (
	historyLimit = 4096
	historyRange = 2 * time.Hour // longest native rule is one hour; includes the SSH multi-step dependency.
)

type AlertDetails struct {
	RuleSHA256      string          `json:"rule_sha256,omitempty"`
	RuleID          string          `json:"rule_id,omitempty"`
	Description     string          `json:"description,omitempty"`
	Tags            []string        `json:"tags,omitempty"`
	Values          []string        `json:"values,omitempty"`
	Steps           []runstore.Step `json:"steps,omitempty"`
	EvidenceOmitted int             `json:"evidence_omitted_at_least,omitempty"`
}

func occurrence(e store.Event) event.Event {
	return event.Event{Time: e.Time, Source: e.Source, Ref: e.ID, Fields: e.Fields}
}

func process(ctx context.Context, db *store.DB, set rules.Set, state store.HostState, batch hostsource.Batch) (store.HostState, error) {
	records := make([]store.HostRecord, 0, len(batch.Records))
	var candidates []event.Event
	for _, record := range batch.Records {
		if err := ctx.Err(); err != nil {
			return state, err
		}
		if len(record.ID) != 64 {
			return state, fmt.Errorf("native source returned an invalid evidence identity")
		}
		if _, err := hex.DecodeString(record.ID); err != nil {
			return state, fmt.Errorf("native source returned an invalid evidence identity")
		}
		e := runstore.SensorEvent(record.ID, record.Event)
		if e.Fields == nil {
			e.Fields = map[string]string{}
		}
		if e.Fields[event.Host] == "" {
			e.Fields[event.Host] = state.Host
		}
		obs := occurrence(e)
		candidate := set.Candidate(obs)
		records = append(records, store.HostRecord{Event: e, Candidate: candidate})
		if candidate {
			candidates = append(candidates, obs)
		}
	}
	var alerts []store.Alert
	if len(candidates) > 0 && state.Version > 0 {
		known, err := db.ExistingHostEvents(ctx, state.RunID, eventIDs(candidates))
		if err != nil {
			return state, err
		}
		candidates = slices.DeleteFunc(candidates, func(e event.Event) bool { return known[e.Ref] })
	}
	if len(candidates) > 0 {
		first, last := candidates[0].Time, candidates[0].Time
		for _, e := range candidates[1:] {
			if e.Time.Before(first) {
				first = e.Time
			}
			if e.Time.After(last) {
				last = e.Time
			}
		}
		hist, err := db.HostHistory(ctx, state.RunID, first.Add(-historyRange), last.Add(historyRange), historyLimit+1)
		if err != nil {
			return state, err
		}
		if len(hist) > historyLimit {
			state.LimitedWindows++
			hist = hist[:historyLimit]
		}
		alerts, err = detectBatch(ctx, db, state.RunID, set, hist, candidates)
		if err != nil {
			return state, err
		}
	}
	state.Skipped += int64(batch.Skipped)
	if batch.Gap {
		state.Gaps++
	}
	state.Cursor = batch.Checkpoint
	return db.CommitHost(ctx, state, records, alerts)
}

func detectBatch(ctx context.Context, db *store.DB, runID string, set rules.Set, history []store.Event, incoming []event.Event) ([]store.Alert, error) {
	// An out-of-order record may move the original threshold crossing onto
	// a different event even though the operator has already seen this burst.
	late := len(history) > 0 && slices.ContainsFunc(incoming, func(e event.Event) bool { return e.Time.Before(history[0].Time) })
	slices.Reverse(history)
	seen := make(map[string]bool, len(history)+len(incoming))
	input := make([]event.Event, 0, len(history)+len(incoming))
	for _, e := range history {
		seen[e.ID] = true
		input = append(input, occurrence(e))
	}
	fresh := make(map[string]bool, len(incoming))
	for _, e := range incoming {
		if seen[e.Ref] {
			continue
		}
		seen[e.Ref], fresh[e.Ref] = true, true
		input = append(input, e)
	}
	if len(fresh) == 0 {
		return nil, nil
	}
	event.Sort(input)
	res, err := set.EvaluateTriggers(ctx, input)
	if err != nil {
		return nil, err
	}
	var alerts []store.Alert
	for _, a := range res.Alerts {
		trigger := input[a.TriggerIndex()].Ref
		links := eventIDs(a.Events)
		meta := AlertDetails{RuleSHA256: a.Rule.SourceDigest, RuleID: a.Rule.ID, Description: a.Rule.Description, Tags: a.Rule.Tags, Values: a.Values}
		for _, part := range a.Parts {
			partIDs := eventIDs(part.Events)
			meta.Steps = append(meta.Steps, runstore.Step{Rule: part.Rule.Name, Title: part.Rule.Title, Count: part.Count, First: part.First, Last: part.Last, EventIDs: partIDs})
			for _, id := range partIDs {
				if !slices.Contains(links, id) {
					links = append(links, id)
				}
			}
		}
		if !fresh[trigger] && !slices.ContainsFunc(links, func(id string) bool { return fresh[id] }) {
			continue
		}
		group := map[string]string{}
		for _, p := range a.Group {
			group[p.Field] = p.Value
		}
		if end := a.ThresholdEnd(); late && !end.IsZero() {
			reported, err := db.HostThresholdReported(ctx, runID, a.Rule.Name, a.Rule.SourceDigest, group, a.First, end)
			if err != nil {
				return nil, err
			}
			if reported {
				continue
			}
		}
		identity, err := json.Marshal([]any{a.Rule.Name, a.Rule.SourceDigest, trigger, group})
		if err != nil {
			return nil, err
		}
		meta.EvidenceOmitted = max(0, a.Count-len(links))
		payload, err := json.Marshal(meta)
		if err != nil {
			return nil, err
		}
		alerts = append(alerts, store.Alert{ID: fmt.Sprintf("a_%x", sha256.Sum256(identity)), Rule: a.Rule.Name, Title: a.Rule.Title, Level: a.Rule.Level, Time: a.Time, First: a.First, Last: a.Last, Count: a.Count, Group: group, EventIDs: links, Payload: payload})
	}
	return alerts, nil
}
func eventIDs(events []event.Event) []string {
	ids := make([]string, 0, len(events))
	seen := make(map[string]bool, len(events))
	for _, e := range events {
		if !seen[e.Ref] {
			seen[e.Ref] = true
			ids = append(ids, e.Ref)
		}
	}
	return ids
}
