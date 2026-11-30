package hostmonitor

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/aiwatch"
	"github.com/kenzietann/omamori/internal/nativereview"
	"github.com/kenzietann/omamori/internal/store"
)

func TestWideWindowRetainsEarlyUnruledBehaviorAndActualApprovedOverlap(t *testing.T) {
	n := 2304
	// The default crosses the old 1024-row boundary. Exercise full queue size
	// on demand without adding thirty thousand database inserts to every test.
	if v := os.Getenv("OMAMORI_TEST_AI_POPULATION"); v != "" {
		size, err := strconv.Atoi(v)
		if err != nil || size < 2048 || size > nativereview.MaxPopulation-16 {
			t.Fatal("invalid fixture size")
		}
		n = size
	}
	ctx := t.Context()
	db, err := store.Open(ctx, store.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "wide.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)
	state := store.HostState{RunID: store.HostRunID("wide", "journal"), Host: "wide", Source: "journal", Updated: now}
	makeRecords := func(start, stop int, prior bool) []store.HostRecord {
		rs := make([]store.HostRecord, 0, stop-start)
		for i := start; i < stop; i++ {
			process := "routine"
			candidate := false
			if !prior {
				switch i {
				case 17:
					process = "rare-unruled"
				case 29:
					process = "candidate"
					candidate = true
				}
			}
			prefix := "ev"
			if prior {
				prefix = "prior"
			}
			fields := map[string]string{"process": process, "action": "observation"}
			if !prior && i == 13 {
				fields["command"] = "/opt/fixture/new-check"
			}
			rs = append(rs, store.HostRecord{Candidate: candidate, Event: store.Event{ID: fmt.Sprintf("%s%05d", prefix, i), Time: now.Add(time.Duration(i) * time.Millisecond), Source: "journal", Ref: "fictional sensor", Fields: fields}})
		}
		return rs
	}
	state, err = db.CommitHost(ctx, state, makeRecords(0, 12, true), nil)
	if err != nil {
		t.Fatal(err)
	}
	ai, err := db.AIState(ctx, state.RunID)
	if err != nil {
		t.Fatal(err)
	}
	ai.Cursor = state.Events
	ai.OverlapIDs = []string{"prior00002"}
	if _, err := db.FinishAI(ctx, state.RunID, 0, ai, nil); err != nil {
		t.Fatal(err)
	}
	const chunk = 256
	for i := 0; i < n; i += chunk {
		state.Updated = now.Add(time.Duration(1+i/chunk) * time.Second)
		state, err = db.CommitHost(ctx, state, makeRecords(i, min(i+chunk, n), false), nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	before := time.Now()
	win, err := db.AIWindow(ctx, state.RunID, ai.Cursor, time.Time{}, true)
	elapsed := time.Since(before)
	if err != nil || win.End-win.Start != int64(n) || win.Population != n || len(win.Records) != store.AIWindowLimit {
		t.Fatalf("population %d, hydrated %d, err %v", win.Population, len(win.Records), err)
	}
	decision := assessWindow(win, nativereview.ActivitySketch{}, now)
	if !decision.Review || !decision.Pick.fresh["ev00013"] {
		t.Fatal("the first-stage database sample dropped an early command inside the common process signature", decision.Pick.fresh)
	}
	pick := selectSample(win)
	if pick.population != n || len(pick.events) != aiwatch.MaxEvents || len(pick.fresh) != aiwatch.MaxEvents-1 {
		t.Fatal("invalid sample counts", pick.population, len(pick.events), len(pick.fresh))
	}
	for _, id := range []string{"ev00000", "ev00017", "ev00029", fmt.Sprintf("ev%05d", n-1)} {
		if !pick.fresh[id] {
			t.Fatalf("missing real observation %s", id)
		}
	}
	if pick.fresh["prior00002"] || pick.similar["prior00002"] != n-2 || pick.similar["ev00017"] != 1 || pick.similar["ev00000"] != n-2 {
		t.Fatal("incorrect full-window population frequencies", pick.similar)
	}
	if _, err := aiwatch.PreviewWindow(t.TempDir(), pick.events, 768, pick.population, pick.similar); err != nil {
		t.Fatal(err)
	}
	// First ingestion batch and the approved local overlap predate this
	// hypothetical remote grant. They must influence neither evidence nor counts.
	win, err = db.AIWindow(ctx, state.RunID, ai.Cursor, now.Add(1500*time.Millisecond), true)
	if err != nil || win.Population != n-chunk {
		t.Fatal(win.Population, err)
	}
	for _, r := range win.Records {
		if r.Prior || r.Ordinal <= ai.Cursor+chunk || r.Similar != n-chunk {
			t.Fatal("pre-grant event or frequency escaped screening", r.Ordinal, r.Similar)
		}
	}
	t.Logf("stratified %d eligible source records, hydrated <=%d, selected %d including early unruled evidence; first snapshot %s", n, store.AIWindowLimit, len(pick.events), elapsed)
}
