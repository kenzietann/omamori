package store

import (
	"errors"
	"testing"
	"time"
)

func TestHuntIdentifiersCannotAliasUnderRedaction(t *testing.T) {
	db, err := Open(t.Context(), Config{DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	h := SavedHunt{Name: "Morning [PHONE:001]", Kind: "events"}
	if err := db.SaveHunt(t.Context(), h); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"Morning 090-1234-5678", "Morning 090-9999-8888"} {
		h.Name = input
		if err := db.SaveHunt(t.Context(), h); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ambiguous save: %v", err)
		}
		if _, err := db.GetHunt(t.Context(), input); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ambiguous lookup: %v", err)
		}
		if err := db.RemoveHunt(t.Context(), input); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ambiguous remove: %v", err)
		}
	}
	if _, err := db.GetHunt(t.Context(), "Morning [PHONE:001]"); err != nil {
		t.Fatal(err)
	}
	h.Name = "unqueryable"
	h.Query.Status = "closed"
	if err := db.SaveHunt(t.Context(), h); !errors.Is(err, ErrInvalid) {
		t.Fatalf("saved filters which event searches refuse: %v", err)
	}
}

func TestEquivalentFixedHuntBoundsSaveIdempotently(t *testing.T) {
	db, err := Open(t.Context(), Config{DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tokyo := time.FixedZone("JST", 9*60*60)
	from := time.Date(2026, 11, 18, 18, 0, 0, 777, tokyo)
	h := SavedHunt{Name: "Fixed", Kind: "events", Query: Query{From: from, To: from.Add(time.Hour)}}
	if err := db.SaveHunt(t.Context(), h); err != nil {
		t.Fatal(err)
	}
	h.Query.From, h.Query.To = h.Query.From.UTC(), h.Query.To.UTC()
	h.Query.Offset, h.Query.Limit = 25, 26
	if err := db.SaveHunt(t.Context(), h); err != nil {
		t.Fatal(err)
	}
	all, err := db.ListHunts(t.Context(), 10, 0)
	if err != nil || len(all) != 1 || all[0].Query.Offset != 0 || !all[0].Query.From.Equal(from) {
		t.Fatalf("fixed bounds: %+v %v", all, err)
	}
}
