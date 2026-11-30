package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/kenzietann/omamori/internal/event"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
)

// The configured store can be on another machine. Resolve it once so the preview
// and the operation always refer to the same destination.
func (b backend) prepareStorePlan(title, summary string, allowCreate bool, work func(context.Context, *store.DB) (tui.Result, error)) (tui.Plan, error) {
	return b.prepareStoreProgressPlan(title, summary, allowCreate, func(ctx context.Context, db *store.DB, _ func(string)) (tui.Result, error) {
		return work(ctx, db)
	})
}

func (b backend) prepareStoreProgressPlan(title, summary string, allowCreate bool, work func(context.Context, *store.DB, func(string)) (tui.Result, error)) (tui.Plan, error) {
	cfg, err := (storageFlags{}).config(b.storageEnv())
	if err != nil {
		return tui.Plan{}, err
	}
	var sources []string
	if b.config.Target != "" {
		sources = []string{b.config.Target}
	}
	check := func() error {
		if cfg.Driver != "sqlite" {
			return nil
		}
		if err := checkStoreLocation(cfg, sources); err != nil {
			return err
		}
		if !allowCreate {
			info, err := os.Stat(cfg.DSN)
			if errors.Is(err, os.ErrNotExist) {
				return errors.New("no local store yet. In Hunt stored evidence, enter a name in Save these filters as. You can also store a detection or tool export, or create an incident case")
			}
			if err != nil || !info.Mode().IsRegular() {
				return errors.New("the configured SQLite database cannot be read")
			}
		}
		return nil
	}
	if err := check(); err != nil {
		return tui.Plan{}, err
	}
	destination := storeDestination(cfg)
	plan := homePlan(title, summary+"\nDatabase: "+destination, func(ctx context.Context, step func(string)) (tui.Result, error) {
		if err := check(); err != nil {
			return tui.Result{}, err
		}
		db, err := store.Open(ctx, cfg)
		if err != nil {
			return tui.Result{}, err
		}
		defer db.Close()
		return work(ctx, db, step)
	})
	plan.Local = cfg.Driver == "sqlite"
	plan.ConsentText = "Use " + destination + " for this operation. No AI provider is used."
	return plan, nil
}

func storeDestination(cfg store.Config) string {
	destination := "the configured " + cfg.Driver + " database server"
	if cfg.Driver == "sqlite" {
		destination = cfg.DSN
	}
	return destination
}

const (
	huntPageSize = 25
	maxHuntPage  = 40001
)

func resultsPage(text string) (int, error) {
	if text == "" {
		return 1, nil
	}
	page, err := strconv.Atoi(text)
	if err != nil || page < 1 || page > maxHuntPage {
		return 0, errors.New("enter a page number between 1 and 40001")
	}
	return page, nil
}

func (b backend) prepareHunt(options tui.Options) (tui.Plan, error) {
	kind := options.HuntKind
	if kind == "" {
		kind = "events"
	}
	if kind != "events" && kind != "alerts" {
		return tui.Plan{}, errors.New("choose events or alerts")
	}
	if (options.HuntField == "") != (options.HuntValue == "") {
		return tui.Plan{}, errors.New("enter both the exact field and its value, or leave both empty")
	}
	page, err := resultsPage(options.HuntPage)
	if err != nil {
		return tui.Plan{}, err
	}
	query := store.Query{Text: options.HuntText, Source: options.HuntSource, RunID: options.HuntRun, Field: options.HuntField, Value: options.HuntValue,
		Limit: huntPageSize + 1, Offset: (page - 1) * huntPageSize}
	for _, bound := range []struct {
		label, text string
		dst         *time.Time
	}{{"From", options.HuntFrom, &query.From}, {"Through", options.HuntTo, &query.To}} {
		if bound.text == "" {
			continue
		}
		*bound.dst, err = time.Parse(time.RFC3339Nano, bound.text)
		if err != nil {
			return tui.Plan{}, fmt.Errorf("enter the %s time with a timezone, e.g. 2026-11-18T00:00:00Z", bound.label)
		}
	}
	if !query.From.IsZero() && !query.To.IsZero() && query.From.After(query.To) {
		return tui.Plan{}, errors.New("the From time must be before or equal to the Through time")
	}
	filters := make(map[string]string)
	for key, value := range map[string]string{"text": query.Text, "source": query.Source, "run": query.RunID, "exact field": query.Field, "exact value": query.Value, "from": options.HuntFrom, "through": options.HuntTo} {
		if value != "" {
			switch key {
			case "exact value":
				filters[key] = exportText(query.Field, value)
			default:
				filters[key] = exportText("", value)
			}
		}
	}
	summary := fmt.Sprintf("Search stored %s, newest first. Page %d.", kind, page)
	if description := evidenceFields(filters); description != "" {
		summary += "\nFilters: " + description
	}
	window, err := huntWindow(options.HuntWindow)
	if err != nil {
		return tui.Plan{}, err
	}
	if window > 0 && (!query.From.IsZero() || !query.To.IsZero()) {
		return tui.Plan{}, errors.New("choose either a rolling window or explicit From and Through times")
	}
	if window > 0 {
		summary += "\nRolling window: " + window.String()
	}
	name := strings.TrimSpace(options.HuntSave)
	if name == "" && strings.TrimSpace(options.HuntHypothesis) != "" {
		return tui.Plan{}, errors.New("enter a saved hunt name to keep the hypothesis")
	}
	if name != "" {
		summary += "\nSave these filters as " + singleLine(exportText("", name)) + "."
	}
	return b.prepareStoreProgressPlan("Hunt stored evidence", summary, name != "", func(ctx context.Context, db *store.DB, step func(string)) (tui.Result, error) {
		if name != "" {
			if step != nil {
				step("Saving hunt filters")
			}
			if err := db.SaveHunt(ctx, store.SavedHunt{Name: name, Hypothesis: options.HuntHypothesis, Kind: kind, Query: query, Window: window}); err != nil {
				return tui.Result{}, err
			}
		}
		if step != nil {
			step("Searching stored " + kind)
		}
		now, _, _ := b.readTime()
		result, err := runHuntPage(ctx, db, kind, query, window, now, page, "Hunt stored evidence")
		if name != "" {
			result.Report = "Saved hunt: " + singleLine(exportText("", name)) + "\n\n" + result.Report
		}
		return result, err
	})
}

func huntWindow(value string) (time.Duration, error) {
	switch value {
	case "":
		return 0, nil
	case "1h":
		return time.Hour, nil
	case "24h":
		return 24 * time.Hour, nil
	case "7d":
		return 7 * 24 * time.Hour, nil
	default:
		return 0, errors.New("choose a supported rolling window")
	}
}

func runHuntPage(ctx context.Context, db *store.DB, kind string, query store.Query, window time.Duration, now time.Time, page int, action string) (tui.Result, error) {
	query.Limit, query.Offset = huntPageSize+1, (page-1)*huntPageSize
	if window > 0 {
		query.To = now.UTC()
		query.From = query.To.Add(-window)
	}
	var rows []string
	if kind == "alerts" {
		matches, err := db.SearchAlerts(ctx, query)
		if err != nil {
			return tui.Result{}, err
		}
		for _, a := range matches {
			stamp := a.Time.UTC().Format(time.RFC3339)
			if a.Group["time_basis"] == "time of review" {
				stamp += " (time of review)"
			}
			rows = append(rows, fmt.Sprintf("[%s] %s  %s\n  %s / %s · %s · %d contributing events", a.Level, stamp, singleLine(a.Title), a.RunID, a.ID, singleLine(a.Rule), a.Count))
		}
	} else {
		matches, err := db.SearchEvents(ctx, query)
		if err != nil {
			return tui.Result{}, err
		}
		for _, e := range matches {
			// Source locations and identifiers let the analyst retrieve the full record
			// even when a stored event has hundreds of fields.
			detail := evidenceFields(huntFields(e.Fields, query.Field))
			rows = append(rows, fmt.Sprintf("%s  %s  %s\n  %s / %s\n  %s", e.Time.UTC().Format(time.RFC3339), singleLine(e.Source), singleLine(e.Ref), e.RunID, e.ID, detail))
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "# Hunt results\n\n%s · page %d\n", kind, page)
	if len(rows) == 0 {
		out.WriteString("No matches on this page. Try page 1 or broaden the filters.\n")
	} else {
		fmt.Fprintf(&out, "Showing matches %d–%d.\n\n", query.Offset+1, query.Offset+min(huntPageSize, len(rows)))
		out.WriteString(strings.Join(rows[:min(huntPageSize, len(rows))], "\n\n"))
		if len(rows) > huntPageSize {
			if page < maxHuntPage {
				fmt.Fprintf(&out, "\n\nMore matches. Open %s and choose page %d.\n", action, page+1)
			} else {
				out.WriteString("\n\nMore matches exceed the pagination limit. Narrow the filters.\n")
			}
		}
	}
	return tui.Result{Complete: true, Report: out.String()}, nil
}

// Keep the readable, normalized fields first. Raw vendor payloads stay in the store.
func huntFields(fields map[string]string, exact string) map[string]string {
	chosen := make(map[string]string)
	add := func(key string) {
		if value := fields[key]; value != "" && len(chosen) < 8 {
			chosen[key] = value
		}
	}
	for _, key := range []string{exact, "action", "host", "process", "src_ip", "dst_ip", "user", "signature", "intel_source", "status_at_review", "domain", "vulnerability_id", "package", "fixed_version", "time_basis", "message"} {
		add(key)
	}
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		if !strings.HasPrefix(key, "raw.") {
			add(key)
		}
	}
	return chosen
}

func cleanLine(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, value)
}

func singleLine(value string) string {
	value = cleanLine(value)
	const limit = 240
	if runes := []rune(value); len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return value
}

func evidenceFields(fields map[string]string) string {
	var parts []string
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		parts = append(parts, singleLine(key)+"="+singleLine(fields[key]))
	}
	return strings.Join(parts, "  ")
}

func (b backend) prepareHashPivot(o tui.Options) (tui.Plan, error) {
	digest, ok := event.ObservableValue("sha256", strings.TrimSpace(o.PivotHash))
	if !ok {
		return tui.Plan{}, errors.New("enter a SHA-256 digest of 64 hexadecimal characters")
	}
	page, err := resultsPage(o.HuntPage)
	if err != nil {
		return tui.Plan{}, err
	}
	return b.prepareStoreProgressPlan("Investigate file hash", "Find events and linked alerts for SHA-256 "+digest+".", false, func(ctx context.Context, db *store.DB, step func(string)) (tui.Result, error) {
		var out strings.Builder
		fmt.Fprintf(&out, "# File hash investigation\n\nSHA-256 %s\n", digest)
		if step != nil {
			step("Counting matching evidence by source")
		}
		query := store.Query{SHA256: digest, Limit: 101}
		counts, err := db.EventSourceCounts(ctx, query)
		if err != nil {
			return tui.Result{}, err
		}
		fmt.Fprintln(&out, "\n## Evidence sources")
		sources := slices.Sorted(maps.Keys(counts))
		for _, source := range sources[:min(100, len(sources))] {
			fmt.Fprintf(&out, "%s · %d\n", singleLine(source), counts[source])
		}
		if len(sources) > 100 {
			out.WriteString("More than 100 sources. Enter a source name to focus the results.\n")
		}
		if len(sources) == 0 {
			out.WriteString("No matching events.\n")
		}
		query.Source = o.PivotSource
		if query.Source != "" {
			fmt.Fprintf(&out, "\nShowing source %s.\n", singleLine(query.Source))
		}
		for _, kind := range []string{"events", "alerts"} {
			if step != nil {
				step("Looking up " + kind + " by SHA-256")
			}
			part, err := runHuntPage(ctx, db, kind, query, 0, time.Time{}, page, "Investigate file hash")
			if err != nil {
				return tui.Result{Report: out.String()}, err
			}
			out.WriteString("\n" + strings.TrimPrefix(part.Report, "# Hunt results\n"))
		}
		out.WriteString("\nUse the run and alert IDs in Incident cases to link selected evidence.\n")
		return tui.Result{Complete: true, Report: out.String()}, nil
	})
}
