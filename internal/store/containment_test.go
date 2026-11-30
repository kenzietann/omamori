package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

func TestOnlyOneReceiptCanHoldADeviceAndStalePollCannotReopenIt(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "cases.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c, err := db.CreateCase(ctx, CaseInput{Title: "Network review"})
	if err != nil {
		t.Fatal(err)
	}
	d, err := db.CreateCase(ctx, CaseInput{Title: "Second review"})
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	results := make(chan ContainmentReceipt, 2)
	for _, id := range []string{c.ID, d.ID} {
		wait.Add(1)
		go func() {
			defer wait.Done()
			r, err := db.ReserveReceipt(ctx, id, "tenant", "device", "Isolate", "Evidence recorded")
			if err == nil {
				results <- r
			}
		}()
	}
	wait.Wait()
	close(results)
	if len(results) != 1 {
		t.Fatalf("device reservations: %d", len(results))
	}
	reserved := <-results
	action, err := db.UpdateReceipt(ctx, reserved, "Pending", "guid", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.UpdateReceipt(ctx, action, "Succeeded", "guid", ""); err != nil {
		t.Fatal(err)
	}
	if _, err = db.UpdateReceipt(ctx, action, "InProgress", "guid", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale poll: %v", err)
	}
	if _, err = db.ReserveReceipt(ctx, d.ID, "tenant", "device", "Unisolate", "Recovery verified"); err != nil {
		t.Fatal(err)
	}
}
