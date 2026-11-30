package store

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestWatchCursorAndEvidenceCommitTogether(t *testing.T) {
	db, err := Open(t.Context(), Config{DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key, id := strings.Repeat("0", 64), strings.Repeat("a", 64)
	now := time.Now().UTC()
	input := RunInput{Mode: "sensor-watch", Made: now, Events: []Event{{ID: id, Time: now, Source: "suricata"}}}
	pos := WatchCursor{File: "test", Line: 1, Offset: 30}
	invalid := input
	invalid.Mode = "INVALID mode"
	if _, err := db.CommitWatch(t.Context(), key, pos, invalid); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid input: %v", err)
	}
	fetched, err := db.WatchPosition(t.Context(), key)
	if err != nil || fetched.Version != 0 {
		t.Fatalf("failed transaction left a cursor: %+v %v", fetched, err)
	}
	next, err := db.CommitWatch(t.Context(), key, pos, input)
	if err != nil || next.Events != 1 {
		t.Fatalf("%+v %v", next, err)
	}
	if _, err := db.CommitWatch(t.Context(), key, pos, input); !errors.Is(err, ErrConflict) {
		t.Fatalf("concurrent cursor overwrite: %v", err)
	}
	next, err = db.CommitWatch(t.Context(), key, next, input)
	if err != nil || next.Duplicates != 1 || next.Events != 1 {
		t.Fatalf("duplicate position: %+v %v", next, err)
	}
	rows, err := db.SearchEvents(t.Context(), Query{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("stored duplicate: %+v %v", rows, err)
	}
}
