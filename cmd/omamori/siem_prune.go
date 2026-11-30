package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
)

const pruneUsage = "usage: omamori siem prune --older-than 30d [--db /absolute/path] [--apply]"

func retentionAge(text string) (time.Duration, error) {
	var d time.Duration
	if days, ok := strings.CutSuffix(text, "d"); ok {
		n, err := strconv.ParseUint(days, 10, 64)
		if err == nil && n <= uint64(math.MaxInt64/int64(24*time.Hour)) {
			d = time.Duration(n) * 24 * time.Hour
		}
	} else {
		d, _ = time.ParseDuration(text)
	}
	if d <= 0 {
		return 0, errors.New("enter a positive retention age, for example 30d or 48h")
	}
	return d, nil
}

func (b backend) prepareHostPrune(cfg store.Config, ageText string, apply bool) (tui.Plan, error) {
	if ageText == "" {
		ageText = "30d"
	}
	d, err := retentionAge(ageText)
	if err != nil {
		return tui.Plan{}, err
	}
	id, err := b.nativeRunID()
	if err != nil {
		return tui.Plan{}, err
	}
	now, _, _ := b.readTime()
	cutoff := now.UTC().Add(-d)
	title := "Preview native evidence retention"
	verb := "Count eligible records"
	if apply {
		title = "Prune old native evidence"
		verb = "Permanently remove eligible records"
	}
	summary := fmt.Sprintf("%s for this host's native run before %s.\nSQLite store: %s\nCase-linked alerts, their evidence and evidence supporting any retained alert are protected. Removing old events also removes their correlation history.", verb, cutoff.Format(time.RFC3339Nano), cfg.DSN)
	plan := homePlan(title, summary, func(ctx context.Context, step func(string)) (tui.Result, error) {
		// Opening a preview never upgrades the database or creates a missing file.
		reader, err := store.OpenReadOnlySQLite(ctx, cfg.DSN)
		if errors.Is(err, os.ErrNotExist) {
			return tui.Result{}, errors.New("no local native store exists yet")
		}
		if err != nil {
			return tui.Result{}, err
		}
		run, err := reader.GetRun(ctx, id)
		if err != nil || run.Mode != store.HostMode {
			reader.Close()
			if errors.Is(err, store.ErrNotFound) || err == nil {
				return tui.Result{}, errors.New("this database has no native run for the current host and source")
			}
			return tui.Result{}, err
		}
		db := reader
		if apply {
			reader.Close()
			db, err = store.Open(ctx, cfg)
			if err != nil {
				return tui.Result{}, err
			}
		}
		defer db.Close()
		var last time.Time
		if step != nil {
			step("Counting old evidence and checking case and alert links")
		}
		counts, err := db.PruneHost(ctx, id, cutoff, apply, func(s store.PruneSummary) {
			if apply && step != nil && time.Since(last) >= 500*time.Millisecond {
				step(fmt.Sprintf("Pruning · %d events and %d alerts removed so far", s.RemovedEvents, s.RemovedAlerts))
				last = time.Now()
			}
		})
		return tui.Result{Complete: err == nil, Report: retentionReport(counts, cutoff, apply)}, err
	})
	if apply {
		plan.ConfirmAction = "prune eligible records"
		plan.ConsentText = "Permanently delete the eligible native records from this local database."
	} else {
		plan.ConsentText = "Read retention counts from the local store."
	}
	return plan, nil
}

func runSIEMPrune(args []string, env environment) int {
	f := flag.NewFlagSet("siem prune", flag.ContinueOnError)
	f.SetOutput(env.stderr)
	age := f.String("older-than", "", "positive retention age (30d, 48h)")
	path := f.String("db", "", "local SQLite store")
	apply := f.Bool("apply", false, "permanently remove eligible records")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		return exitOK
	} else if err != nil || f.NArg() != 0 || *age == "" {
		fmt.Fprintln(env.stderr, pruneUsage)
		return exitUsage
	}
	if _, err := retentionAge(*age); err != nil {
		fmt.Fprintln(env.stderr, err)
		return exitUsage
	}
	b := backend{env: env}
	cfg, err := b.nativeDatabase()
	if *path != "" {
		cfg, err = (storageFlags{path: *path}).config(environment{home: env.home})
	}
	if err == nil {
		var plan tui.Plan
		plan, err = b.prepareHostPrune(cfg, *age, *apply)
		if err == nil {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			plan.Confirm()
			var result tui.Result
			result, err = plan.Run(ctx, func(s string) { fmt.Fprintln(env.stderr, s) })
			if result.Report != "" {
				fmt.Fprint(env.stdout, result.Report)
			}
		}
	}
	if err != nil {
		fmt.Fprintln(env.stderr, "omamori:", err)
		return exitFailed
	}
	return exitOK
}

func retentionReport(p store.PruneSummary, cutoff time.Time, apply bool) string {
	var out strings.Builder
	fmt.Fprintf(&out, "# Native evidence retention\n\nCutoff (strictly older): %s\nEligible in preview: %d events · %d alerts\nProtected at preview: %d case-linked alerts · %d events supporting retained alerts\n", cutoff.UTC().Format(time.RFC3339Nano), p.EligibleEvents, p.EligibleAlerts, p.KeptCaseAlerts, p.KeptLinkedEvents)
	if apply {
		fmt.Fprintf(&out, "Removed: %d events · %d alerts\nThe checkpoint and lifetime collection counters were preserved.\n", p.RemovedEvents, p.RemovedAlerts)
	} else {
		out.WriteString("Preview only. No records were removed.\n")
	}
	if p.WALBusy {
		out.WriteString("A reader is using the WAL. Close long-lived database readers and run apply again to release its disk space.\n")
	}
	return out.String()
}
