package rules

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/event"
)

const (
	MaxEvidence = 50
	maxValuesIn = 200
	maxHits     = 500_000
)

type Pair struct {
	Field string
	Value string
}

type Alert struct {
	Rule   *Rule
	Time   time.Time
	First  time.Time
	Last   time.Time
	Group  []Pair
	Count  int
	Events []event.Event
	Values []string
	Parts  []*Alert

	order int
	// While evaluating nested rules, retain the bounds of each extension of this burst.
	history []burstPoint
	// Extent of the reconstructed count burst for streaming deduplication.
	// User-visible evidence always retains its original onset bounds.
	streamBurstEnd time.Time
}

type burstPoint struct {
	order, events, values int
	last                  time.Time
}

func (alert *Alert) recordPoint(order int) {
	alert.history = append(alert.history, burstPoint{order, len(alert.Events), len(alert.Values), alert.Last})
}

// atOrder returns the evidence that was available at this input event. Equal timestamps
// still have a stable order. A count fires once and can grow after another rule uses it.
func (alert *Alert) atOrder(order int) *Alert {
	points := alert.history
	if len(points) == 0 || points[len(points)-1].order <= order {
		return alert
	}
	n := sort.Search(len(points), func(i int) bool { return points[i].order > order })
	point := points[n-1] // callers only use an alert after it fired
	frozen := *alert
	frozen.Last = point.last
	frozen.Count -= len(points) - n
	frozen.Events = frozen.Events[:point.events:point.events]
	frozen.Values = frozen.Values[:point.values:point.values]
	frozen.history = nil
	return &frozen
}

type Result struct {
	Alerts []*Alert
	Cut    []string
}

func (alert *Alert) field(name string) (string, bool) {
	if alert.Rule.correlation == nil {
		return alert.Events[0].Get(name)
	}
	canonical := event.Canonical(name)
	for _, pair := range alert.Group {
		if event.Canonical(pair.Field) == canonical {
			return pair.Value, true
		}
	}

	// A hit of a correlation also has a field when every event that it kept has it with one value:
	// ten failed logins on one host are a hit "on that host", whatever the hit was grouped by.
	shared := ""
	for _, kept := range alert.Events {
		value, found := kept.Get(name)
		if !found || value == "" || shared != "" && value != shared {
			return "", false
		}
		shared = value
	}

	return shared, shared != ""
}

func (alert *Alert) addEvents(events []event.Event) {
	room := MaxEvidence - len(alert.Events)
	if room <= 0 {
		return
	}
	if len(events) > room {
		events = events[:room]
	}
	alert.Events = append(alert.Events, events...)
}

func (set Set) Evaluate(events []event.Event) Result {
	result, _ := set.EvaluateContext(context.Background(), events)
	return result
}

func (set Set) EvaluateContext(ctx context.Context, events []event.Event) (Result, error) {
	return set.results(ctx, events, false)
}

// EvaluateTriggers returns the evidence available when each threshold first fired.
// Indexes refer to the supplied events after a stable time sort.
func (set Set) EvaluateTriggers(ctx context.Context, events []event.Event) (Result, error) {
	return set.results(ctx, events, true)
}

func (alert *Alert) TriggerIndex() int { return alert.order }

// ThresholdEnd returns the last hit of the reconstructed count burst. It is
// only set by EvaluateTriggers and does not change the evidence at the onset.
func (alert *Alert) ThresholdEnd() time.Time { return alert.streamBurstEnd }

// Candidate identifies observations that any base rule can consume. Correlation
// history only needs these records, while all host records remain searchable.
func (set Set) Candidate(e event.Event) bool {
	for _, r := range set.rules {
		if r.detection != nil && r.fitsSource(e) && r.detection.match(e) {
			return true
		}
	}
	return false
}

func (set Set) results(ctx context.Context, events []event.Event, onsets bool) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	hits, cut := set.evaluate(ctx, events, onsets)
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	var result Result
	result.Cut = cut
	for _, rule := range set.rules {
		if set.quiet[rule] {
			continue
		}
		result.Alerts = append(result.Alerts, hits[rule]...)
	}
	sort.SliceStable(result.Alerts, func(first, second int) bool { return result.Alerts[first].order < result.Alerts[second].order })

	return result, ctx.Err()
}

func (set Set) evaluate(ctx context.Context, events []event.Event, onsets bool) (map[*Rule][]*Alert, []string) {
	sorted := make([]event.Event, len(events))
	copy(sorted, events)
	event.Sort(sorted)

	hits := make(map[*Rule][]*Alert, len(set.rules))
	var cut []string
	for _, rule := range set.ordered {
		if ctx.Err() != nil {
			return nil, nil
		}
		var found []*Alert
		if rule.detection != nil {
			found = rule.detect(ctx, sorted)
		} else {
			found = rule.correlate(ctx, set.merge(rule, hits), set.referenced[rule] || onsets)
		}
		if len(found) > maxHits {
			found = found[:maxHits]
			cut = append(cut, rule.Title)
		}
		hits[rule] = found
	}
	for rule, found := range hits {
		if rule.correlation == nil {
			continue
		}
		for i, hit := range found {
			if onsets {
				found[i] = hit.atOrder(hit.order)
				if rule.correlation.kind == eventCount || rule.correlation.kind == valueCount {
					found[i].streamBurstEnd = hit.Last
				}
			}
			hit.history = nil
		}
	}

	return hits, cut
}

func (rule *Rule) detect(ctx context.Context, sorted []event.Event) []*Alert {
	var found []*Alert
	for index, candidate := range sorted {
		if index%256 == 0 && ctx.Err() != nil {
			return nil
		}
		if !rule.fitsSource(candidate) || !rule.detection.match(candidate) {
			continue
		}
		found = append(found, &Alert{
			Rule: rule, Time: candidate.Time, First: candidate.Time, Last: candidate.Time,
			Count: 1, Events: sorted[index : index+1 : index+1], order: index,
		})
		if len(found) > maxHits {
			break
		}
	}

	return found
}

func (rule *Rule) fitsSource(candidate event.Event) bool {
	for key, wanted := range rule.LogSource {
		value, found := candidate.Fields[key]
		if !found || !slices.ContainsFunc(strings.Split(wanted, "|"), func(choice string) bool { return strings.EqualFold(value, choice) }) {
			return false
		}
	}

	return true
}

type step struct {
	hit   *Alert
	index int
}

func (set Set) merge(rule *Rule, hits map[*Rule][]*Alert) []step {
	var steps []step
	for index, reference := range rule.correlation.references {
		for _, hit := range hits[set.byName[reference]] {
			steps = append(steps, step{hit: hit, index: index})
		}
	}
	sort.SliceStable(steps, func(first, second int) bool {
		if steps[first].hit.order == steps[second].hit.order && rule.correlation.kind == temporalOrdered {
			// Finish earlier chains before this same event can replace their first steps.
			// The order check in inOrder still prevents one event from filling two steps.
			return steps[first].index > steps[second].index
		}

		return steps[first].hit.order < steps[second].hit.order
	})

	return steps
}

func (rule *Rule) groupOf(current step) (key string, group []Pair, complete bool) {
	var builder strings.Builder
	for _, field := range rule.correlation.groupBy {
		source := field
		if fields, aliased := rule.correlation.aliases[field]; aliased {
			source = fields[current.index]
		}
		value, found := current.hit.field(source)
		if !found || value == "" {
			return "", nil, false
		}
		builder.WriteString(value)
		builder.WriteByte(0)
		group = append(group, Pair{Field: field, Value: value})
	}

	return builder.String(), group, true
}

// An implicit grouping field (such as host on a burst counted by IP) must still
// agree across the evidence when the next stage consumes the burst.
func (rule *Rule) stillInGroup(hit, snapshot *Alert, index int, group []Pair) bool {
	if len(hit.history) == 0 || len(group) == 0 {
		return true
	}
	_, actual, complete := rule.groupOf(step{snapshot, index})
	return complete && slices.Equal(actual, group)
}

func (rule *Rule) correlate(ctx context.Context, steps []step, keepHistory bool) []*Alert {
	groups := map[string]*groupState{}
	var found []*Alert
	for index, current := range steps {
		if index%256 == 0 && ctx.Err() != nil {
			return nil
		}
		whenFired := current.hit.atOrder(current.hit.order)
		key, group, complete := rule.groupOf(step{whenFired, current.index})
		if !complete {
			continue
		}
		state := groups[key]
		if state == nil {
			state = &groupState{group: group, latest: make([]*Alert, len(rule.correlation.references))}
			groups[key] = state
		}

		var fired *Alert
		switch rule.correlation.kind {
		case eventCount, valueCount:
			fired = rule.count(state, whenFired, keepHistory)
		case temporal:
			fired = rule.together(state, current)
		default:
			fired = rule.inOrder(state, current)
		}
		if fired != nil {
			found = append(found, fired)
		}
	}

	return found
}

type groupState struct {
	group  []Pair
	window []*Alert
	burst  *Alert
	values map[string]int
	latest []*Alert
	chains [][]*Alert
}

func (rule *Rule) count(state *groupState, hit *Alert, keepHistory bool) *Alert {
	settings := rule.correlation
	value := ""
	if settings.kind == valueCount {
		var found bool
		if value, found = hit.field(settings.field); !found || value == "" {
			return nil
		}
	}

	if state.burst != nil {
		if hit.Time.Sub(state.burst.Last) <= settings.timespan {
			if keepHistory && len(state.burst.history) == 0 {
				state.burst.recordPoint(state.burst.order)
			}
			state.burst.Count++
			state.burst.Last = hit.Last
			state.burst.addEvents(hit.Events)
			if settings.kind == valueCount && state.values[value] == 0 && len(state.burst.Values) < maxValuesIn {
				state.values[value] = 1
				state.burst.Values = append(state.burst.Values, value)
			}
			if keepHistory {
				state.burst.recordPoint(hit.order)
			}

			return nil
		}
		state.burst, state.window, state.values = nil, nil, nil
	}

	state.window = append(state.window, hit)
	if settings.kind == valueCount {
		if state.values == nil {
			state.values = map[string]int{}
		}
		state.values[value]++
	}
	for hit.Time.Sub(state.window[0].Time) > settings.timespan {
		if settings.kind == valueCount {
			expired, _ := state.window[0].field(settings.field)
			state.values[expired]--
			if state.values[expired] == 0 {
				delete(state.values, expired)
			}
		}
		state.window[0] = nil
		state.window = state.window[1:]
	}

	reached := len(state.window)
	if settings.kind == valueCount {
		reached = len(state.values)
	}
	if reached < settings.threshold {
		return nil
	}
	alert := &Alert{
		Rule: rule, Time: hit.Time, First: state.window[0].First, Last: hit.Last,
		Group: state.group, Count: len(state.window), order: hit.order,
	}
	clear(state.values)
	for _, earlier := range state.window {
		alert.addEvents(earlier.Events)
		if settings.kind == valueCount && len(alert.Values) < maxValuesIn {
			text, _ := earlier.field(settings.field)
			if state.values[text] == 0 {
				state.values[text] = 1
				alert.Values = append(alert.Values, text)
			}
		}
	}
	state.burst = alert
	state.window = nil

	return alert
}

func (rule *Rule) together(state *groupState, current step) *Alert {
	state.latest[current.index] = current.hit
	parts := make([]*Alert, len(state.latest))
	for i, earlier := range state.latest {
		if earlier == nil {
			return nil
		}
		parts[i] = earlier.atOrder(current.hit.order)
		if current.hit.Time.Sub(parts[i].Last) > rule.correlation.timespan || !rule.stillInGroup(earlier, parts[i], i, state.group) {
			return nil
		}
	}

	sort.SliceStable(parts, func(first, second int) bool { return parts[first].order < parts[second].order })
	state.latest = make([]*Alert, len(parts))

	return rule.joined(state.group, parts)
}

func (rule *Rule) inOrder(state *groupState, current step) *Alert {
	last := len(rule.correlation.references) - 1
	if state.chains == nil {
		state.chains = make([][]*Alert, last+1)
	}

	if current.index == 0 {
		state.chains[0] = []*Alert{current.hit}

		return nil
	}

	before := state.chains[current.index-1]
	if before == nil {
		return nil
	}
	previous := before[len(before)-1]
	if current.hit.order <= previous.order {
		return nil
	}
	observed := previous.atOrder(current.hit.order - 1)
	if current.hit.Time.Sub(observed.Last) > rule.correlation.timespan || !rule.stillInGroup(previous, observed, current.index-1, state.group) {
		return nil
	}

	chain := append(append([]*Alert{}, before...), current.hit)
	chain[len(before)-1] = observed
	if current.index < last {
		state.chains[current.index] = chain

		return nil
	}
	state.chains = nil
	chain[last] = current.hit.atOrder(current.hit.order)

	return rule.joined(state.group, chain)
}

func (rule *Rule) joined(group []Pair, parts []*Alert) *Alert {
	final := parts[len(parts)-1]
	alert := &Alert{Rule: rule, Time: final.Time, First: parts[0].First, Last: final.Last, Group: group, Parts: parts, order: final.order}
	share := MaxEvidence / len(parts)
	for _, part := range parts {
		alert.Count += part.Count
		if part.First.Before(alert.First) {
			alert.First = part.First
		}
		if part.Last.After(alert.Last) {
			alert.Last = part.Last
		}
		events := part.Events
		if len(events) > share {
			events = events[:share]
		}
		alert.addEvents(events)
	}

	return alert
}
