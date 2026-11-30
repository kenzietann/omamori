package hostmonitor

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/aiwatch"
	"github.com/kenzietann/omamori/internal/nativereview"
	"github.com/kenzietann/omamori/internal/store"
)

// All records and timestamps are synthetic. The sample comparison serializes
// the guarded request locally. It never opens a connection or loads a model.
func activityWindow(start int64, now time.Time, n int) store.AIWindow {
	win := store.AIWindow{Start: start, End: start + int64(n)}
	for i := range n {
		ord := start + int64(i) + 1
		win.Records = append(win.Records, store.AIRecord{Ordinal: ord, Event: store.Event{
			RunID: "fixture", Source: "macos", ID: fmt.Sprintf("fixture%d", ord), Time: now.Add(time.Duration(i) * time.Millisecond),
			Fields: map[string]string{"process": "system-observer", "log_level": "Info", "message": fmt.Sprintf("Tracking item %d in progress", ord)},
		}})
	}
	return win
}

func TestAdaptiveOfflineReplay(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	var sketch nativereview.ActivitySketch
	var beforeCalls, afterCalls, beforeBytes, afterBytes, locallyHandled int
	bytesFor := func(pick sample) int {
		t.Helper()
		fit, err := fitForDispatch(dir, pick, 384)
		if err != nil {
			t.Fatal(err)
		}
		req, err := aiwatch.PreviewWindow(dir, fit.events, 384, fit.population, fit.similar)
		if err != nil {
			t.Fatal(err)
		}
		packet, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		return len(packet)
	}
	const minutes, rows = 40, 64
	for minute := range minutes {
		at := now.Add(time.Duration(minute) * time.Minute)
		win := activityWindow(int64(minute*rows), at, rows)
		if minute == 12 {
			win.Records[17].Event.Fields["command"] = "/opt/fixture/audit-inventory"
		}
		beforeCalls++
		beforeBytes += bytesFor(selectSample(win))
		decision := assessWindow(win, sketch, at)
		want := minute == 0 || minute == 12 || minute == 30
		if decision.Review != want {
			t.Fatalf("minute %d reason %q, review %v", minute, decision.Reason, decision.Review)
		}
		if decision.Review {
			afterCalls++
			afterBytes += bytesFor(decision.Pick)
			if minute == 12 && !decision.Pick.fresh[win.Records[17].Event.ID] {
				t.Fatal("changed command omitted")
			}
			sketch = decision.AfterReview(decision.Pick, aiwatch.Result{})
		} else {
			if len(decision.Pick.events) != 0 || decision.Compacted != rows {
				t.Fatal("routine window generated a packet or lost counts", decision)
			}
			locallyHandled += decision.Compacted
			sketch = decision.Next
		}
		// Simulate a service restart and load the durable, hash-only checkpoint.
		b, err := json.Marshal(sketch)
		if err != nil {
			t.Fatal(err)
		}
		var restored nativereview.ActivitySketch
		if err = json.Unmarshal(b, &restored); err != nil || !restored.ValidFor(win.End, at) {
			t.Fatal("checkpoint failed", err)
		}
		sketch = restored
	}
	if afterBytes >= beforeBytes || afterCalls != 3 || locallyHandled != (minutes-3)*rows {
		t.Fatal(beforeBytes, afterBytes, afterCalls, locallyHandled)
	}
	t.Logf("%d records/%d one-minute windows, 1 changed command. Fixed sampler: %d requests, %d guarded JSON bytes. Adaptive: %d requests, %d bytes, %d records in local-only windows. Serialized bytes exclude provider framing, output and tokenization.", minutes*rows, minutes, beforeCalls, beforeBytes, afterCalls, afterBytes, locallyHandled)
}

func TestAdaptiveReviewCreditsOnlySubmittedPatterns(t *testing.T) {
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	win := activityWindow(0, now, 2)
	win.Records[0].Event.Fields["command"] = "fixture-A"
	win.Records[1].Event.Fields["command"] = "fixture-B"
	first := assessWindow(win, nativereview.ActivitySketch{}, now)
	actual := thinSample(first.Pick)
	if len(actual.events) != 1 {
		t.Fatal(actual)
	}
	saved := first.AfterReview(actual, aiwatch.Result{})
	stored := win.Records[0].Event
	if actual.fresh[stored.ID] {
		stored = win.Records[1].Event
	}
	if saved.Patterns[nativereview.ActivityKey(stored.RunID, stored.Source, stored.Fields)].ReviewedAt != 0 {
		t.Fatal("dropped observation received review credit")
	}
	next := activityWindow(2, now.Add(time.Minute), 1)
	next.Records[0].Event.Fields = stored.Fields
	d := assessWindow(next, saved, now.Add(time.Minute))
	if !d.Review || !d.Pick.fresh[next.Records[0].Event.ID] {
		t.Fatal("unsampled behavior suppressed", d)
	}
}

func TestAdaptiveRecurringSecuritySignals(t *testing.T) {
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	var sketch nativereview.ActivitySketch
	cursor := int64(0)
	for _, minute := range []int{0, 1, 2, 11, 12} {
		at := now.Add(time.Duration(minute) * time.Minute)
		win := activityWindow(cursor, at, 5)
		cursor = win.End
		for i := range win.Records {
			outcome := "failure"
			if i == 4 {
				outcome = "success"
			}
			win.Records[i].RuleMatch = true
			win.Records[i].Event.Fields = map[string]string{"action": "login", "outcome": outcome, "user": "test", "src_ip": "192.0.2.55"}
		}
		if minute == 12 {
			win.Records[2].Event.Fields["src_ip"] = "192.0.2.56"
		}
		d := assessWindow(win, sketch, at)
		want := minute == 0 || minute >= 11
		if d.Review != want {
			t.Fatalf("minute %d expected review %v, got %v: %s", minute, want, d.Review, d.Reason)
		}
		if minute == 0 && (d.Reason != "Authentication failures followed by success" || len(d.Pick.fresh) != 5) {
			t.Fatal("missing ordered evidence", d.Pick, d.Reason)
		}
		if minute == 12 && !d.Pick.fresh[win.Records[2].Event.ID] {
			t.Fatal("new actor suppressed")
		}
		if d.Review {
			sketch = d.AfterReview(d.Pick, aiwatch.Result{})
		} else {
			sketch = d.Next
		}
	}
}

func TestPeriodicAuditRotatesStablePatterns(t *testing.T) {
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	var sketch nativereview.ActivitySketch
	var cursor int64
	revisited := map[string]bool{}
	for _, minute := range []int{0, 1, 2, 31, 61, 91} {
		at := now.Add(time.Duration(minute) * time.Minute)
		win := activityWindow(cursor, at, 12)
		cursor = win.End
		for i := range win.Records {
			win.Records[i].Event.Fields["process"] = fmt.Sprintf("fixture-%02d", i)
		}
		d := assessWindow(win, sketch, at)
		if d.Review {
			sketch = d.AfterReview(d.Pick, aiwatch.Result{})
			if minute >= 31 {
				if !d.Audit {
					t.Fatalf("minute %d not audited", minute)
				}
				for _, e := range d.Pick.events {
					revisited[e.Fields["process"]] = true
				}
			}
		} else {
			sketch = d.Next
		}
	}
	if len(revisited) != 12 {
		t.Fatalf("periodic audits repeatedly favored the same processes: %v", revisited)
	}
}

func TestOnlyGenericNoveltyAndRoutineAuditsCoalesce(t *testing.T) {
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	win := activityWindow(0, now, 8)
	first := assessWindow(win, nativereview.ActivitySketch{}, now)
	if !first.Review || first.Coalesce {
		t.Fatal("initial baseline deferred")
	}
	sketch := first.AfterReview(first.Pick, aiwatch.Result{})
	for _, tc := range []struct {
		name                              string
		minute                            int
		generic, command, match, coalesce bool
	}{
		{name: "new service message", minute: 1, generic: true, coalesce: true},
		{name: "changed command", minute: 1, command: true},
		{name: "native rule", minute: 1, match: true},
		{name: "baseline audit", minute: 31, coalesce: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := now.Add(time.Duration(tc.minute) * time.Minute)
			next := activityWindow(win.End, at, 8)
			if tc.generic {
				next.Records[0].Event.Fields["message"] = "Cache is ready for another request"
			}
			if tc.command {
				next.Records[0].Event.Fields["command"] = "/opt/fixture/status"
			}
			next.Records[0].RuleMatch = tc.match
			d := assessWindow(next, sketch, at)
			if !d.Review || d.Coalesce != tc.coalesce {
				t.Fatal(d.Reason, d.Review, d.Coalesce)
			}
		})
	}
}

func TestThinningKeepsTheTriggerAndPrioritizesTheActualSequence(t *testing.T) {
	now := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	base := activityWindow(0, now, 10)
	first := assessWindow(base, nativereview.ActivitySketch{}, now)
	sketch := first.AfterReview(first.Pick, aiwatch.Result{})
	win := activityWindow(base.End, now.Add(time.Minute), 10)
	win.Records[1].Event.Fields["command"] = "/opt/fixture/new-behavior"
	d := assessWindow(win, sketch, now.Add(time.Minute))
	p := d.Pick
	for len(p.events) > 1 {
		p = thinSample(p)
		if !p.fresh[win.Records[1].Event.ID] {
			t.Fatal("new command lost", p)
		}
	}

	seq := activityWindow(0, now, 14)
	for i := 2; i <= 5; i++ {
		outcome := "failure"
		if i == 5 {
			outcome = "success"
		}
		seq.Records[i].Event.Fields = map[string]string{"action": "login", "outcome": outcome, "user": "fixture", "src_ip": "192.0.2.4"}
	}
	d = assessWindow(seq, nativereview.ActivitySketch{}, now)
	p = d.Pick
	for len(p.events) > 1 {
		p = thinSample(p)
		if !p.fresh[seq.Records[5].Event.ID] {
			t.Fatal("authentication outcome lost", p)
		}
		if len(p.events) >= 4 {
			for i := 2; i <= 5; i++ {
				if !p.fresh[seq.Records[i].Event.ID] {
					t.Fatal("ordered evidence dropped while capacity remained", p)
				}
			}
		}
	}
	prior := seq.Records[0].Event
	fresh := seq.Records[1].Event
	p = sample{events: []store.Event{fresh, prior}, priority: []string{prior.ID}, fresh: map[string]bool{fresh.ID: true}}
	if next := thinSample(p); !next.fresh[fresh.ID] || len(next.events) != 1 {
		t.Fatal("only context survived", next)
	}
}
