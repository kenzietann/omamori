package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/kenzietann/omamori/internal/event"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/kenzietann/omamori/internal/kev"
	"github.com/kenzietann/omamori/internal/sanitizer"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/toolreview"
	"github.com/kenzietann/omamori/internal/tui"
)

var exportNames = map[string]string{"misp": "MISP", "stix": "STIX 2.1", "sandbox": "CAPE / Cuckoo", "nmap": "Nmap", "trivy": "Trivy", "clamav": "ClamAV", "volatility": "Volatility 3 windows.pslist"}

func (b backend) prepareToolReview(options tui.Options) (tui.Plan, error) {
	kind, name := options.ExportType, filepath.Clean(options.ExportFile)
	if exportNames[kind] == "" {
		return tui.Plan{}, errors.New("choose a supported export format")
	}
	if !fs.ValidPath(name) || name == "." || filepath.IsAbs(name) {
		return tui.Plan{}, errors.New("give a relative file path inside the evidence folder")
	}
	summary := fmt.Sprintf("Read %s as a %s export. Only the saved file is inspected.", exportText("", name), exportNames[kind])
	location := "Display the findings in this terminal."
	var cfg store.Config
	if options.Store {
		var err error
		cfg, err = (storageFlags{}).config(b.storageEnv())
		if err != nil {
			return tui.Plan{}, err
		}
		if err := checkStoreLocation(cfg, []string{b.config.Target}); err != nil {
			return tui.Plan{}, err
		}
		location = "Save the observations and linked scanner findings to " + storeDestination(cfg) + "."
	}
	page, err := resultsPage(options.ExportPage)
	if err != nil {
		return tui.Plan{}, err
	}
	cutoff, err := indicatorCutoff(options.IndicatorExpiry)
	if err != nil {
		return tui.Plan{}, err
	}
	if !cutoff.IsZero() {
		summary += "\nLocal indicator expiry: " + cutoff.Format(time.RFC3339)
	}
	plan := homePlan("Review tool exports", summary+"\n"+location, func(ctx context.Context, step func(string)) (tui.Result, error) {
		if step != nil {
			step("Reading the saved " + exportNames[kind] + " export")
		}
		data, err := readToolExport(b.config.Target, name)
		if err != nil {
			return tui.Result{}, err
		}
		if step != nil {
			step(fmt.Sprintf("Parsing %d bytes of %s evidence", len(data), exportNames[kind]))
		}
		now, _, _ := b.readTime()
		parsed, err := toolreview.ParseAt(ctx, kind, data, now, cutoff)
		if err != nil {
			return tui.Result{}, err
		}
		return b.reviewExport(ctx, parsed, options, name, page, fmt.Sprintf("%x", sha256.Sum256(data)), cfg, step)
	})
	plan.Local = !options.Store || cfg.Driver == "sqlite"
	plan.ConsentText = location + " No AI provider is used."
	return plan, nil
}

func (b backend) reviewExport(ctx context.Context, parsed toolreview.Report, options tui.Options, name string, page int, digest string, cfg store.Config, step func(string)) (tui.Result, error) {
	kind := options.ExportType
	now, _, _ := b.readTime()
	intelNote := ""
	if kind == "trivy" {
		intelNote = b.matchCatalog(parsed.Rows)
	}
	input := store.RunInput{Made: now.UTC(), Mode: "tool-review", Label: exportNames[kind] + " export"}
	source := exportText("", name)
	coverage, err := json.Marshal(map[string]any{"source_file": source, "sha256": digest, "summary": parsed.Summary, "partial": parsed.Partial, "time_basis": "time of review", "catalog": intelNote})
	if err != nil {
		return tui.Result{}, err
	}
	input.Coverage = coverage
	start := (page - 1) * huntPageSize
	if step != nil {
		step(fmt.Sprintf("Preparing %d evidence rows", len(parsed.Rows)))
	}
	rows, err := exportRows(ctx, parsed.Rows, &input, kind, source, start, options.Store)
	if err != nil {
		return tui.Result{}, err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "# %s export\n\n%s\nFile: %s\nSHA-256: %s\n", exportNames[kind], parsed.Summary, source, digest)
	if parsed.Partial {
		out.WriteString("Coverage is incomplete. Review the source export before closing a finding.\n")
	}
	if intelNote != "" {
		fmt.Fprintln(&out, intelNote)
	}
	if len(rows) > 0 {
		fmt.Fprintf(&out, "\nRows %d–%d of %d · page %d\n\n%s\n", start+1, start+len(rows), len(parsed.Rows), page, strings.Join(rows, "\n\n"))
	} else if page > 1 {
		fmt.Fprintf(&out, "\nPage %d is empty. This export has %d rows.\n", page, len(parsed.Rows))
	}
	if start+len(rows) < len(parsed.Rows) {
		fmt.Fprintf(&out, "\nOpen Review tool exports and choose page %d for more.\n", page+1)
	}
	result := tui.Result{Report: out.String(), Complete: !parsed.Partial}
	if options.Store {
		if step != nil {
			step("Saving sanitized observations and alert links")
		}
		if err := checkStoreLocation(cfg, []string{b.config.Target}); err != nil {
			return result, err
		}
		db, err := store.Open(ctx, cfg)
		if err != nil {
			return result, err
		}
		defer db.Close()
		run, err := saveExport(ctx, db, input, b.config.Target, name, parsed.Rows)
		if err != nil {
			return result, err
		}
		if kind == "sandbox" || kind == "misp" || kind == "stix" {
			result.Report += "\nUse Investigate file hash to find stored observations for a sample SHA-256.\n"
		}
		result.Report += fmt.Sprintf("\nStored run: %s\n%d events and %d scanner alerts. Timeline entries use the first review time, %s.\n", run.ID, run.EventCount, run.AlertCount, run.Made.UTC().Format(time.RFC3339))
		if cfg.Driver == "sqlite" && kind != "nmap" && kind != "volatility" {
			result.Report += "AI monitor → Settings → Queue a saved investigation accepts this run ID.\n"
		}
	}
	return result, nil
}

// Pages and retries of one import share a run. A changed source or enrichment
// produces a new immutable revision. Absolute evidence paths stay out of the store.
func saveExport(ctx context.Context, db *store.DB, input store.RunInput, target, name string, rows []toolreview.Row) (store.Run, error) {
	root, err := filepath.EvalSymlinks(target)
	if err != nil {
		return store.Run{}, errors.New("the evidence folder could not be resolved")
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return store.Run{}, err
	}
	hash := sha256.New()
	encoder := json.NewEncoder(hash)
	if err := encoder.Encode([]string{"omamori:tool-review:v1", root, name, input.Label, string(input.Coverage)}); err != nil {
		return store.Run{}, err
	}
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return store.Run{}, err
		}
		if err := encoder.Encode(row); err != nil {
			return store.Run{}, err
		}
	}
	input.ID = fmt.Sprintf("r_%x", hash.Sum(nil))
	if old, err := db.GetRun(ctx, input.ID); err == nil || !errors.Is(err, store.ErrNotFound) {
		return old, err
	}
	run, err := db.SaveRun(ctx, input)
	if errors.Is(err, store.ErrConflict) {
		// Another operator saved this same content while we prepared the transaction.
		return db.GetRun(ctx, input.ID)
	}
	return run, err
}

func exportRows(ctx context.Context, records []toolreview.Row, input *store.RunInput, kind, source string, start int, save bool) ([]string, error) {
	var rows []string
	for i, record := range records {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		visible := i >= start && i < start+huntPageSize
		if !visible && !save {
			continue
		}
		fields := make(map[string]string, len(record.Fields)+1)
		for k, v := range record.Fields {
			fields[k] = exportText(k, v)
		}
		ref := source + " " + record.Ref
		if visible {
			label := ref
			if record.Level != "" {
				label = "[" + record.Level + "] " + ref
			}
			rows = append(rows, label+"\n  "+evidenceFields(fields))
		}
		if !save {
			continue
		}
		fields["time_basis"] = "time of review"
		ev := store.Event{ID: fmt.Sprintf("e%d", i+1), Time: input.Made, Source: kind, Ref: ref, Fields: fields}
		input.Events = append(input.Events, ev)
		if record.Level != "" {
			input.Alerts = append(input.Alerts, store.Alert{ID: fmt.Sprintf("a%d", len(input.Alerts)+1), Rule: kind + "_reported_finding", Title: exportText("", record.Title),
				Level: record.Level, Time: ev.Time, First: ev.Time, Last: ev.Time, Count: 1, EventIDs: []string{ev.ID}, Group: fields})
		}
	}
	return rows, nil
}

func readToolExport(directory, name string) ([]byte, error) {
	const maxBytes = toolreview.MaxBytes
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, errors.New("the evidence folder cannot be opened")
	}
	defer root.Close()
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("cannot open this export. Check the path inside the evidence folder and choose a regular file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, errors.New("choose a regular export file of at most 16 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return nil, errors.New("the export could not be read within the 16 MiB limit")
	}
	return data, nil
}

func exportText(key, text string) string {
	if v, ok := event.ObservableValue(key, text); ok {
		return v
	}
	if key == "src_ip" || key == "dst_ip" || key == "address" {
		if ip, err := netip.ParseAddr(text); err == nil && ip.Zone() == "" {
			return ip.Unmap().String()
		}
	}
	clean, _ := (&sanitizer.Sanitizer{}).Sanitize(text)
	return cleanLine(clean)
}

func (b backend) matchCatalog(rows []toolreview.Row) string {
	catalog, err := kev.Load(kev.CachePath(b.config.OutputBase))
	if errors.Is(err, os.ErrNotExist) {
		return "KEV comparison unavailable. Download the CISA catalog in the TUI to enable offline matching."
	}
	if err != nil {
		return "KEV comparison unavailable. Refresh the unreadable cached catalog in the TUI."
	}
	listed := make(map[string]bool, len(catalog.Entries))
	for _, entry := range catalog.Entries {
		listed[entry.CVE] = true
	}
	matches := 0
	for _, row := range rows {
		if listed[row.Fields["vulnerability_id"]] {
			row.Fields["cisa_kev"] = "listed"
			row.Fields["kev_release"] = catalog.Version
			matches++
		}
	}
	// Matched rows go first; the reference still identifies the original source location.
	slices.SortStableFunc(rows, func(a, b toolreview.Row) int { return strings.Compare(b.Fields["cisa_kev"], a.Fields["cisa_kev"]) })
	return fmt.Sprintf("CISA KEV release %s · %d matching package findings. This is catalog membership only.", catalog.Version, matches)
}
