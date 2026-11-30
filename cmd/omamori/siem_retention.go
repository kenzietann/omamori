package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/kenzietann/omamori/internal/hostsiem"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
)

func (b backend) prepareHostRetention(cfg store.Config, action, age, repeats string) (tui.Plan, error) {
	if action == "" {
		action = "status"
	}
	id, err := b.nativeRunID()
	if err != nil {
		return tui.Plan{}, err
	}
	if action == "status" {
		return localHomePlan("Host storage status", "Read the collector’s storage usage and retention policy.", func(ctx context.Context) (tui.Result, error) {
			out, err := hostRetentionReport(ctx, cfg.DSN, id)
			return tui.Result{Report: out, Complete: err == nil}, err
		}), nil
	}
	if action != "preview" && action != "enable" && action != "disable" {
		return tui.Plan{}, store.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, err := store.OpenReadOnlySQLite(ctx, cfg.DSN)
	if errors.Is(err, os.ErrNotExist) {
		return tui.Plan{}, errors.New("set up native collection first")
	}
	if err != nil {
		return tui.Plan{}, err
	}
	defer db.Close()
	ready, err := db.HostRetentionReady(ctx)
	if err != nil {
		return tui.Plan{}, err
	}
	if !ready {
		return tui.Plan{}, errors.New("upgrade the collector with Set up native collection before configuring automatic retention")
	}
	state, err := db.HostState(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return tui.Plan{}, errors.New("wait for the first native collection checkpoint")
	}
	if err != nil {
		return tui.Plan{}, err
	}
	policy, err := db.HostRetention(ctx, id)
	if err != nil {
		return tui.Plan{}, err
	}
	if age != "" {
		policy.RawAge, err = retentionAge(age)
		if err != nil || !policy.Valid() {
			return tui.Plan{}, errors.New("enter a target age between 1h and 365d")
		}
	}
	switch repeats {
	case "", "current":
	case "group":
		policy.GroupMacRepeats = true
	case "keep":
		policy.GroupMacRepeats = false
	default:
		return tui.Plan{}, store.ErrInvalid
	}
	policy.Enabled = action != "disable"
	detail := retentionDescription(policy, state.Source)
	if action == "preview" {
		return localHomePlan("Preview automatic retention", detail, func(ctx context.Context) (tui.Result, error) {
			out, err := previewHostRetention(ctx, cfg.DSN, id, policy)
			return tui.Result{Report: out, Complete: err == nil}, err
		}), nil
	}
	title := "Save automatic retention"
	if !policy.Enabled {
		title = "Turn off automatic retention"
	}
	plan := homePlan(title, detail+"\n\nLocal store · "+cfg.DSN, func(ctx context.Context, step func(string)) (tui.Result, error) {
		if step != nil {
			step("Saving the policy for the running collector")
		}
		db, err := store.Open(ctx, cfg)
		if err != nil {
			return tui.Result{}, err
		}
		saved, err := db.SetHostRetention(ctx, id, policy)
		db.Close()
		if errors.Is(err, store.ErrConflict) {
			return tui.Result{}, errors.New("the policy changed since this preview. Reopen Storage & retention")
		}
		if err != nil {
			return tui.Result{}, err
		}
		out := fmt.Sprintf("Saved policy revision %d. The collector applies it on its next poll.\n\n%s\n\nOpen Storage status to see the applied revision, space reclaimed and repeat counts.", saved.Revision, detail)
		return tui.Result{Report: out, Complete: true}, nil
	})
	plan.ConsentText = "Write the retention policy to the local SQLite store."
	if policy.Enabled {
		plan.ConfirmAction = "save automatic retention"
		plan.ConsentText = "Authorize recurring removal of eligible native records from the active database."
	}
	return plan, nil
}

func retentionDescription(p store.HostRetentionPolicy, source string) string {
	if !p.Enabled {
		return "Automatic cleanup and repeat grouping are off. The collector pauses if its 4 GiB store fills."
	}
	desc := fmt.Sprintf("Keep unlinked host events for up to %s. At 3.5 GiB, clean up older eligible events toward 3.25 GiB, keeping the latest 15 minutes of the collected stream. All alerts and their linked evidence stay protected. Unlinked rule inputs keep at least 26 hours of stream history.", p.RawAge)
	if p.GroupMacRepeats && source == "macos" {
		desc += "\n\nGroup exact repeats of two known syspolicyd diagnostics into one sample per five minutes plus a count and time range. Rule inputs keep their own rows. Cleanup prioritizes unlinked, ungrouped copies of these messages older than one hour."
	}
	return desc
}

func hostRetentionReport(ctx context.Context, path, id string) (string, error) {
	db, err := store.OpenReadOnlySQLite(ctx, path)
	if errors.Is(err, os.ErrNotExist) {
		return "Set up native collection to create the local host store.", nil
	}
	if err != nil {
		return "", err
	}
	defer db.Close()
	u, err := hostsiem.ReadStorageUsage(ctx, db, path)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "# Storage & retention\n\n**%.2f GiB / %.2f GiB active** · %.0f%% used\nSQLite pages in use %.2f GiB · WAL %.1f MiB\nDatabase file %.2f GiB allocated, including reusable pages\n",
		gib(u.UsedBytes()), gib(hostsiem.StoreCapBytes), 100*float64(u.UsedBytes())/float64(hostsiem.StoreCapBytes), gib(u.EventStoreBytes), float64(u.WALBytes)/(1<<20), gib(u.AllocatedBytes))
	ready, err := db.HostRetentionReady(ctx)
	if err != nil {
		return "", err
	}
	if !ready {
		out.WriteString("\nUpgrade the collector with Set up native collection to configure automatic retention.\n")
		return out.String(), nil
	}
	s, err := db.HostState(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		out.WriteString("\nWaiting for the first native collection checkpoint.\n")
		return out.String(), nil
	}
	if err != nil {
		return "", err
	}
	run, err := db.GetRun(ctx, id)
	if err != nil {
		return "", err
	}
	p, err := db.HostRetention(ctx, id)
	if err != nil {
		return "", err
	}
	label := "Off"
	if p.Enabled {
		label = "On"
	}
	if s.Retention.Revision != p.Revision {
		label += " · pending collector poll"
	}
	fmt.Fprintf(&out, "\nNative collection **%s** · %s\nAutomatic retention **%s** · policy %d\nSearchable now · %d events · %d alerts\n\n%s\n", singleLine(s.State), singleLine(s.Detail), label, p.Revision, run.EventCount, run.AlertCount, retentionDescription(p, s.Source))
	fmt.Fprintf(&out, "\nAutomatic cleanup · %d events reclaimed (%d known diagnostics prioritized)\nRepeats grouped on intake · %d\n", s.Retention.ReclaimedEvents, s.Retention.ReclaimedDiagnostics, s.Retention.GroupedRepeats)
	if !s.Retention.LastReclaimed.IsZero() {
		fmt.Fprintln(&out, "Last cleanup · "+s.Retention.LastReclaimed.UTC().Format(time.RFC3339))
	}
	if u.UsedBytes() >= hostsiem.ReclaimStartBytes {
		out.WriteString("\nStorage pressure · the store is above the 3.5 GiB cleanup threshold.\n")
	}
	groups, err := db.RecentHostRepeats(ctx, id)
	if err != nil {
		return "", err
	}
	if len(groups) > 0 {
		out.WriteString("\n## Recent syspolicyd groups\n\n")
		for _, g := range groups {
			fmt.Fprintf(&out, "- %d occurrences · %s to %s UTC · %s\n", g.Occurrences, g.First.Format("Jan 02 15:04:05"), g.Last.Format("15:04:05"), singleLine(g.Message))
		}
	}
	return out.String(), nil
}

func gib(bytes int64) float64 { return float64(bytes) / (1 << 30) }

func previewHostRetention(ctx context.Context, path, id string, p store.HostRetentionPolicy) (string, error) {
	db, err := store.OpenReadOnlySQLite(ctx, path)
	if err != nil {
		return "", err
	}
	defer db.Close()
	state, err := db.HostState(ctx, id)
	if err != nil {
		return "", err
	}
	timeNow := time.Now().UTC()
	diagnostic, regular := hostsiem.ReclaimFilters(state, p, timeNow, false)
	_, pressure := hostsiem.ReclaimFilters(state, p, timeNow, true)
	var out strings.Builder
	fmt.Fprintf(&out, "# Automatic retention preview\n\n%s\n\n", retentionDescription(p, state.Source))
	specs := []struct {
		name   string
		filter store.HostReclaimFilter
	}{
		{"Normal age limit", regular}, {"Under storage pressure", pressure},
	}
	if p.GroupMacRepeats && state.Source == "macos" {
		specs = append(specs, struct {
			name   string
			filter store.HostReclaimFilter
		}{"Known syspolicyd diagnostic copies", diagnostic})
	}
	for _, item := range specs {
		n, err := db.PreviewHostReclaim(ctx, id, item.filter)
		if err != nil {
			return "", err
		}
		lowerBound := ""
		if n == store.HostReclaimPageSize {
			lowerBound = "at least "
		}
		fmt.Fprintf(&out, "- %s · %s%d eligible events\n", item.name, lowerBound, n)
	}
	out.WriteString("\nCounts can overlap. Preview leaves all records in place.\n")
	return out.String(), nil
}

func runSIEMRetention(args []string, env environment) int {
	action := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("siem retention [status|preview|enable|disable]", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	age := fs.String("keep", "", "target age of unlinked native events (default 24h; accepts 6h or 3d)")
	repeats := fs.String("mac-repeats", "current", "syspolicyd repeat handling: group, keep or current")
	path := fs.String("db", "", "absolute path to the local SQLite store")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return exitOK
	} else if err != nil || fs.NArg() != 0 {
		return exitUsage
	}
	b := backend{env: env}
	cfg, err := b.nativeDatabase()
	if *path != "" {
		cfg, err = (storageFlags{path: *path}).config(environment{home: env.home})
	}
	if err == nil {
		var plan tui.Plan
		plan, err = b.prepareHostRetention(cfg, action, *age, *repeats)
		if err == nil {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			plan.Confirm()
			var result tui.Result
			result, err = plan.Run(ctx, func(step string) { fmt.Fprintln(env.stderr, step) })
			if result.Report != "" {
				fmt.Fprintln(env.stdout, result.Report)
			}
		}
	}
	if err != nil {
		fmt.Fprintln(env.stderr, "omamori:", err)
		return exitFailed
	}
	return exitOK
}
