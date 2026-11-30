package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kenzietann/omamori/internal/kev"
	"github.com/kenzietann/omamori/internal/taskrun"
	"github.com/kenzietann/omamori/internal/tui"
)

func TestCatalogConfirmationAndOfflineSearch(t *testing.T) {
	b := backend{config: taskrun.Config{Target: t.TempDir(), OutputBase: t.TempDir()}}
	path := kev.CachePath(b.config.OutputBase)
	plan, err := b.Prepare(tui.Setup{Task: tui.TaskKEV, Options: tui.Options{CatalogFilter: "internal.example"}})
	if err != nil || plan.Local || !plan.Download || !strings.Contains(plan.Preview, kev.URL) || strings.Contains(plan.Preview, "internal.example") {
		t.Fatalf("download plan: %+v, %v", plan, err)
	}
	if _, err := plan.Run(context.Background(), nil); !errors.Is(err, taskrun.ErrNotConfirmed) {
		t.Errorf("unconfirmed download: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cache before confirmation: %v", err)
	}

	setup := tui.Setup{Task: tui.TaskKEV, Options: tui.Options{CatalogMode: "cached", CatalogFilter: "widget"}}
	cached, err := b.Prepare(setup)
	if err != nil || !cached.Local || cached.Download {
		t.Fatalf("cache plan: %+v, %v", cached, err)
	}
	cached.Confirm()
	if _, err := cached.Run(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "Download the latest catalog") {
		t.Errorf("missing-cache result: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	data := `{"catalogVersion":"2026.11.17","dateReleased":"2026-11-17T12:00:00Z","count":2,"vulnerabilities":[{"cveID":"CVE-2026-1234","vendorProject":"A","product":"Widget","vulnerabilityName":"Issue","dateAdded":"2026-11-17","requiredAction":"Apply patch."},{"cveID":"CVE-2026-1235","vendorProject":"B","product":"Other","vulnerabilityName":"Issue","dateAdded":"2026-11-16","requiredAction":"Apply patch."}]}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cached, err = b.Prepare(setup)
	if err != nil {
		t.Fatal(err)
	}
	cached.Confirm()
	result, err := cached.Run(context.Background(), nil)
	if err != nil || !result.Complete || !strings.Contains(result.Report, "CVE-2026-1234") || strings.Contains(result.Report, "CVE-2026-1235") || !strings.Contains(result.Report, "Apply patch.") {
		t.Errorf("cache search: %+v %v", result, err)
	}
}
