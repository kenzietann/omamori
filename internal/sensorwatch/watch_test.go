package sensorwatch

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/intake"
	"github.com/kenzietann/omamori/internal/store"
)

const eve = `{"timestamp":"2026-11-18T10:00:00+0000","event_type":"alert","flow_id":123,"src_ip":"192.0.2.10","dest_ip":"192.0.2.11","alert":{"signature_id":42,"signature":"Test IDS match","severity":1}}`
const wazuh = `{"timestamp":"2026-11-18T10:00:00Z","agent":{"id":"001","name":"client"},"decoder":{"name":"test"},"rule":{"id":"123","level":10,"description":"Test endpoint alert"}}`

func openWatch(t *testing.T) (*follower, string) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	db, err := store.Open(t.Context(), store.Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "watch.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	w := &follower{db: db, root: root, format: "suricata", sensor: "test-sensor", name: "eve.json", key: strings.Repeat("1", 64), buffer: make([]byte, chunkSize)}
	t.Cleanup(func() {
		if w.file != nil {
			w.file.Close()
		}
	})
	return w, filepath.Join(dir, w.name)
}

func put(t *testing.T, path, data string, appendOnly bool) {
	t.Helper()
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if appendOnly {
		flags = os.O_APPEND | os.O_WRONLY
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(data)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}

func drain(t *testing.T, w *follower) string {
	t.Helper()
	for range 30 {
		more, state, err := w.poll(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !more {
			return state
		}
	}
	t.Fatal("watcher did not become idle")
	return ""
}

func TestIngestionRestartsRotatesAndPreservesRepeatedLines(t *testing.T) {
	w, path := openWatch(t)
	if got := drain(t, w); !strings.Contains(got, "Waiting") {
		t.Fatal(got)
	}
	put(t, path, eve+"\n"+eve+"\n"+"bad JSON\n"+eve[:30], false)
	if got := drain(t, w); !strings.Contains(got, "end of a record") || w.pos.Events != 2 || w.pos.Alerts != 2 || w.pos.Skipped != 1 {
		t.Fatalf("%s %+v", got, w.pos)
	}
	old := w.pos
	w.file.Close()
	w.file = nil
	put(t, path, eve[30:]+"\n", true)
	if err := os.Rename(path, path+".2"); err != nil {
		t.Fatal(err)
	}
	put(t, path+".1", eve+"\n", false)
	put(t, path, eve+"\n", false)
	w.pos = store.WatchCursor{}
	var err error
	w.pos, err = w.db.WatchPosition(t.Context(), w.key)
	if err != nil || w.pos != old {
		t.Fatalf("restart checkpoint: %+v %v", w.pos, err)
	}
	drain(t, w)
	if w.pos.Events != 5 || w.pos.Alerts != 5 || w.pos.Gaps != 0 || w.pos.Rotations != 2 {
		t.Fatalf("rotated: %+v", w.pos)
	}
	matches, err := w.db.SearchEvents(t.Context(), store.Query{Source: "suricata", Field: "sensor", Value: "test-sensor"})
	if err != nil || len(matches) != 5 {
		t.Fatalf("hunt events: %v %v", len(matches), err)
	}
	alerts, err := w.db.SearchAlerts(t.Context(), store.Query{Rule: "suricata_42", Level: "high"})
	if err != nil || len(alerts) != 5 || len(alerts[0].EventIDs) != 1 {
		t.Fatalf("hunt alerts: %v %v", len(alerts), err)
	}
	// copytruncate can regrow beyond the old offset between polls. The anchor detects replacement.
	put(t, path, strings.Repeat(" ", 17)+eve+"\n"+eve+"\n", false)
	drain(t, w)
	if w.pos.Events != 7 || w.pos.Generation != 1 || w.pos.Gaps != 1 {
		t.Fatalf("copytruncate: %+v", w.pos)
	}
	last := w.pos
	drain(t, w)
	if w.pos != last {
		t.Fatalf("idle replay: %+v", w.pos)
	}
}

func TestGapsOversizedRecordsAndSafeInput(t *testing.T) {
	w, path := openWatch(t)
	put(t, path, strings.Repeat("x", chunkSize*2), false)
	drain(t, w)
	if w.pos.Skipped != 1 || !w.pos.Discarding {
		t.Fatalf("long incomplete line: %+v", w.pos)
	}
	put(t, path, "\n"+eve+"\n", true)
	drain(t, w)
	if w.pos.Line != 2 || w.pos.Events != 1 || w.pos.Skipped != 1 {
		t.Fatalf("recovery: %+v", w.pos)
	}
	w.file.Close()
	w.file = nil
	if err := os.Rename(path, filepath.Join(t.TempDir(), "lost")); err != nil {
		t.Fatal(err)
	}
	put(t, path, eve+"\n", false)
	drain(t, w)
	if w.pos.Gaps != 1 || w.pos.Events != 2 {
		t.Fatalf("missing rotated input: %+v", w.pos)
	}
	link := filepath.Join(filepath.Dir(path), "outside")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if f, err := w.open("outside"); err == nil {
		f.Close()
		t.Fatal("followed a symlink")
	}
	if ValidSource("../escape", "suricata") {
		t.Fatal("accepted path escape")
	}
}

func TestWazuhFollowStopsAndCanBeHuntedFromAnotherConnection(t *testing.T) {
	dir := t.TempDir()
	cfg := store.Config{DSN: filepath.Join(t.TempDir(), "db")}
	db, err := store.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	reader, err := store.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	put(t, filepath.Join(dir, "alerts.json"), wazuh+"\n", false)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- Follow(ctx, db, dir, "alerts.json", intake.FormatWazuh, "test", func(s Status) {
			if s.Cursor.Events == 1 {
				select {
				case ready <- struct{}{}:
				default:
				}
			}
		})
	}()
	select {
	case <-ready:
	case e := <-done:
		t.Fatal(e)
	case <-time.After(5 * time.Second):
		t.Fatal("watcher did not store Wazuh event")
	}
	alerts, err := reader.SearchAlerts(t.Context(), store.Query{Rule: "wazuh_123", Level: "high"})
	if err != nil || len(alerts) != 1 || alerts[0].Title != "Test endpoint alert" {
		t.Fatalf("Wazuh hunt: %v %v", alerts, err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("watcher did not stop")
	}
}
