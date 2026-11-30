package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/kenzietann/omamori/internal/pathguard"
	"github.com/kenzietann/omamori/internal/reportwriter"
	"github.com/kenzietann/omamori/internal/tui"
)

var techniqueTag = regexp.MustCompile(`(?i)^attack\.(t[0-9]{4}(\.[0-9]{3})?)$`)

const coverageDescription = "Each entry counts rules that declare the technique in their tags. Detection effectiveness requires separate validation."

type navigatorTechnique struct {
	ID      string `json:"techniqueID"`
	Score   int    `json:"score"`
	Comment string `json:"comment"`
	Color   string `json:"color"`
}

func (b backend) prepareCoverage(options tui.Options) (tui.Plan, error) {
	summary := "Read event and file rule tags to list their ATT&CK technique mappings."
	sources := []string{b.config.Target}
	for _, source := range []struct{ label, path, fallback string }{
		{"Event rules", options.Rules, "built-in detection and forensic rules"},
		{"File rules", options.FileRules, "built-in file rules"},
	} {
		location := source.fallback
		if source.path != "" {
			location = source.path
			if source.label != "File rules" || source.path != "none" {
				folder, err := b.expandPath(source.path)
				if err != nil {
					return tui.Plan{}, err
				}
				sources = append(sources, folder)
				location = folder
			}
		}
		summary += "\n" + source.label + ": " + cleanLine(location)
	}
	filter := strings.ToLower(strings.TrimSpace(options.CoverageFilter))
	if filter != "" {
		summary += "\nFilter: " + singleLine(exportText("", filter))
	}
	var directory string
	const filename = "navigator-layer.json"
	if options.Navigator {
		if b.config.OutputBase == "" {
			return tui.Plan{}, errors.New("the output folder is missing")
		}
		directory = filepath.Join(b.config.OutputBase, "coverage-"+rand.Text())
		for _, source := range sources {
			if err := pathguard.CheckOutputFolder(source, directory); err != nil {
				return tui.Plan{}, err
			}
		}
		summary += "\nWrite the matching Enterprise Navigator layer to " + filepath.Join(directory, filename)
	}
	plan := localHomePlan("ATT&CK rule coverage", summary, func(ctx context.Context) (tui.Result, error) {
		events, _, err := b.homeRules(options, true)
		if err != nil {
			return tui.Result{}, err
		}
		files, err := b.homeFileRules(options)
		if err != nil {
			return tui.Result{}, err
		}
		m := ruleMappings{filter: filter, byID: make(map[string][]string)}
		for _, rule := range events.Rules() {
			if err := m.add(ctx, "event", rule.Name, rule.Title, rule.Tags); err != nil {
				return tui.Result{}, err
			}
		}
		if files != nil {
			for _, rule := range files.Rules() {
				if err := m.add(ctx, "file", rule.Name, rule.Title, rule.Tags); err != nil {
					return tui.Result{}, err
				}
			}
		}
		report, techniques := m.report()
		result := tui.Result{Complete: true, Report: report}
		if directory == "" {
			return result, nil
		}
		if err := ctx.Err(); err != nil {
			return tui.Result{}, err
		}
		layer := struct {
			Name        string               `json:"name"`
			Domain      string               `json:"domain"`
			Description string               `json:"description"`
			Versions    map[string]string    `json:"versions"`
			Techniques  []navigatorTechnique `json:"techniques"`
		}{"Omamori rule tags", "enterprise-attack", coverageDescription, map[string]string{"navigator": "4.9.0", "layer": "4.5"}, techniques}
		data, err := json.MarshalIndent(layer, "", "  ")
		if err != nil {
			return tui.Result{}, err
		}
		writer, err := reportwriter.NewRun(sources, directory)
		if err != nil {
			return tui.Result{}, err
		}
		if err := writer.Write(filename, string(data)+"\n"); err != nil {
			return tui.Result{}, err
		}
		result.SavedTo = filepath.Join(directory, filename)
		return result, nil
	})
	plan.ConsentText = "Read rule metadata on this computer."
	return plan, nil
}

type ruleMappings struct {
	filter                       string
	total, unmapped, mappedBytes int
	byID                         map[string][]string
}

func (m *ruleMappings) add(ctx context.Context, kind, name, title string, tags []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.total++
	label := kind + " · " + singleLine(exportText("", name)) + " · " + singleLine(exportText("", title))
	nameMatches := strings.Contains(strings.ToLower(label), m.filter)
	seen := make(map[string]bool)
	for _, tag := range tags {
		match := techniqueTag.FindStringSubmatch(strings.TrimSpace(tag))
		if match == nil {
			continue
		}
		id := strings.ToUpper(match[1])
		if seen[id] {
			continue
		}
		seen[id] = true
		if nameMatches || strings.Contains(strings.ToLower(id), m.filter) {
			m.mappedBytes += len(label) + len(id) + 16
			if m.mappedBytes > 4<<20 {
				return errors.New("the mapping is over 4 MiB. Narrow the filter to view or export a smaller layer")
			}
			m.byID[id] = append(m.byID[id], label)
		}
	}
	if len(seen) == 0 {
		m.unmapped++
	}
	return nil
}

func (m ruleMappings) report() (string, []navigatorTechnique) {
	var report strings.Builder
	fmt.Fprintf(&report, "# ATT&CK rule coverage\n\nLoaded rules: %d · tagged: %d · unmapped: %d\nMatching technique IDs: %d\n%s\n",
		m.total, m.total-m.unmapped, m.unmapped, len(m.byID), coverageDescription)
	techniques := make([]navigatorTechnique, 0, len(m.byID))
	for _, id := range slices.Sorted(maps.Keys(m.byID)) {
		labels := m.byID[id]
		slices.Sort(labels)
		fmt.Fprintf(&report, "\n%s  (%d rules)\n", id, len(labels))
		comment := strings.Join(labels, "\n")
		report.WriteString(comment + "\n")
		techniques = append(techniques, navigatorTechnique{ID: id, Score: len(labels), Comment: comment, Color: "#3a7ff6"})
	}
	if len(techniques) == 0 {
		report.WriteString("\nNo technique tags match. Check the filter and rule folders.")
	}
	return report.String(), techniques
}
