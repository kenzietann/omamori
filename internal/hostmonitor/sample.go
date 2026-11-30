// Package hostmonitor runs continuous, bounded model reviews independently of collection.
package hostmonitor

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/kenzietann/omamori/internal/aiwatch"
	"github.com/kenzietann/omamori/internal/nativereview"
	"github.com/kenzietann/omamori/internal/store"
)

type sample struct {
	priority   []string // Evidence IDs in dispatch priority order, including sequence context.
	workflow   bool
	population int
	similar    map[string]int
	events     []store.Event
	fresh      map[string]bool
}

// Use full-population frequencies for the final model selection, not counts
// from the already-stratified document subset.
func selectSample(window store.AIWindow) sample {
	out := sample{population: window.Population, fresh: map[string]bool{}, similar: map[string]int{}}
	var fresh []store.AIRecord
	var meta []nativereview.Stratum
	for _, r := range window.Records {
		if r.Prior {
			if len(out.events) < 4 {
				out.events = append(out.events, r.Event)
				out.similar[r.Event.ID] = r.Similar
			}
			continue
		}
		f := r.Event.Fields
		fresh = append(fresh, r)
		meta = append(meta, nativereview.Stratum{Signature: nativereview.EventSignature(r.Event.Source, f), Frequency: r.Similar, Observed: r.Observed, Rule: r.RuleMatch, Candidate: r.NativeCandidate || f["outcome"] == "failure" || f["action"] == "login" || f["action"] == "user_created"})
	}
	// Direct callers with an unstratified window (e.g. fixtures) still receive
	// accurate counts for the supplied records.
	if window.Population == 0 {
		out.population = len(fresh)
		freq := map[nativereview.Signature]int{}
		for _, m := range meta {
			freq[m.Signature]++
		}
		for i := range meta {
			meta[i].Frequency = freq[meta[i].Signature]
		}
		for _, e := range out.events {
			out.similar[e.ID] = freq[nativereview.EventSignature(e.Source, e.Fields)]
		}
	}
	for _, i := range nativereview.Stratify(meta, aiwatch.MaxEvents-len(out.events)) {
		e := fresh[i].Event
		out.events = append(out.events, e)
		out.fresh[e.ID] = true
		out.similar[e.ID] = meta[i].Frequency
	}
	return out
}

func checkedAlerts(result aiwatch.Result, s sample, provider, model string) []store.AIFinding {
	byID := map[string]store.Event{}
	for _, e := range s.events {
		byID[e.ID] = e
	}
	var findings []store.AIFinding
	for _, f := range result.Findings {
		if len(f.EventIDs) == 0 || !slices.ContainsFunc(f.EventIDs, func(id string) bool { return s.fresh[id] }) {
			continue
		}
		ids := slices.Clone(f.EventIDs)
		slices.Sort(ids)
		// A retry or a newly overlapping window cannot recreate the same finding.
		key, _ := json.Marshal([]any{f.Category, f.Relation, ids})
		first, last := byID[ids[0]].Time, byID[ids[0]].Time
		for _, id := range ids {
			t := byID[id].Time
			if t.Before(first) {
				first = t
			}
			if t.After(last) {
				last = t
			}
		}
		assessment := "suspected activity; analyst verification required"
		if s.workflow {
			assessment = "source finding selected for analyst triage"
		}
		payload, _ := json.Marshal(struct {
			Assessment string          `json:"assessment"`
			Provider   string          `json:"provider"`
			Model      string          `json:"model"`
			Finding    aiwatch.Finding `json:"finding"`
		}{assessment, provider, model, f})
		rule := "ai_watch_" + f.Category
		alert := store.Alert{ID: fmt.Sprintf("ai_%x", sha256.Sum256(key)), Rule: rule, Title: "AI hypothesis · " + strings.ReplaceAll(f.Category, "_", " "), Level: f.Level, Time: last, First: first, Last: last, Count: len(ids), EventIDs: ids, Group: map[string]string{"assessment": "suspected", "category": f.Category, "relation": f.Relation}, Payload: payload}
		// The deduplication ID refers to exact evidence. Desktop notifications
		// additionally coalesce repeated suspicions for the same actor and level.
		lastEvent := byID[f.EventIDs[len(f.EventIDs)-1]]
		actors := make(map[string]string)
		for _, field := range []string{"user", "src_ip", "dst_ip", "process", "service", "unit", "program"} {
			if v := lastEvent.Fields[field]; v != "" {
				actors[field] = v
			}
		}
		noticeKey := key
		if len(actors) > 0 {
			noticeKey, _ = json.Marshal([]any{rule, f.Relation, f.Level, actors})
		}
		findings = append(findings, store.AIFinding{Alert: alert, Reason: f.Summary + " " + f.NextStep, Fingerprint: fmt.Sprintf("%x", sha256.Sum256(noticeKey))})
	}
	return findings
}
