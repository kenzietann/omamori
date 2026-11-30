package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
)

func (b backend) prepareSavedHunts(o tui.Options) (tui.Plan, error) {
	mode := o.SavedMode
	if mode == "" {
		mode = "list"
	}
	name := strings.TrimSpace(o.SavedName)
	if mode != "list" && name == "" {
		return tui.Plan{}, errors.New("enter a saved hunt name")
	}
	page, err := resultsPage(o.HuntPage)
	if err != nil {
		return tui.Plan{}, err
	}
	summary := "List saved hunt names, hypotheses and filters."
	switch mode {
	case "list":
	case "run":
		summary = "Run saved hunt " + exportText("", name) + " against the configured store."
	case "remove":
		summary = "Permanently remove the saved definition " + exportText("", name) + ". Evidence and cases stay in the store."
	default:
		return tui.Plan{}, errors.New("choose a saved hunt action")
	}
	return b.prepareStoreProgressPlan("Saved hunts", summary, false, func(ctx context.Context, db *store.DB, step func(string)) (tui.Result, error) {
		if step != nil {
			step("Reading saved hunts")
		}
		switch mode {
		case "remove":
			if err := db.RemoveHunt(ctx, name); err != nil {
				return tui.Result{}, err
			}
			return tui.Result{Complete: true, Report: "Removed saved hunt " + exportText("", name) + "."}, nil
		case "run":
			h, err := db.GetHunt(ctx, name)
			if errors.Is(err, store.ErrNotFound) {
				return tui.Result{}, errors.New("hunt not found. Choose List saved hunts to see its name")
			}
			if err != nil {
				return tui.Result{}, err
			}
			if step != nil {
				step("Running saved filters over current evidence")
			}
			now, _, _ := b.readTime()
			result, err := runHuntPage(ctx, db, h.Kind, h.Query, h.Window, now, page, "Saved hunts, select Run a saved hunt,")
			result.Report = describeHunt(h) + "\n\n" + result.Report
			return result, err
		default:
			hunts, err := db.ListHunts(ctx, huntPageSize+1, (page-1)*huntPageSize)
			if err != nil {
				return tui.Result{}, err
			}
			var out strings.Builder
			fmt.Fprintf(&out, "# Saved hunts · page %d\n", page)
			for _, h := range hunts[:min(huntPageSize, len(hunts))] {
				fmt.Fprintln(&out, "\n"+describeHunt(h))
			}
			if len(hunts) == 0 {
				out.WriteString("\nNo saved hunts on this page. In Hunt stored evidence, enter your filters and a name in Save these filters as.\n")
			}
			if len(hunts) > huntPageSize {
				if page < maxHuntPage {
					fmt.Fprintf(&out, "\nContinue on page %d.\n", page+1)
				} else {
					out.WriteString("\nMore definitions exceed the list pagination limit. Run a hunt by its name.\n")
				}
			}
			return tui.Result{Complete: true, Report: out.String()}, nil
		}
	})
}

func describeHunt(h store.SavedHunt) string {
	q := h.Query
	parts := []string{singleLine(h.Name) + " · " + h.Kind}
	for _, p := range [][2]string{{"Hypothesis", h.Hypothesis}, {"Text", q.Text}, {"Source", q.Source}, {"Run", q.RunID}, {"Case", q.CaseID}, {"Severity", q.Level}, {"Rule", q.Rule}, {"SHA-256", q.SHA256}} {
		if p[1] != "" {
			parts = append(parts, "  "+p[0]+": "+cleanLine(p[1]))
		}
	}
	if q.Field != "" {
		parts = append(parts, "  "+cleanLine(q.Field)+": "+cleanLine(q.Value))
	}
	if h.Window > 0 {
		parts = append(parts, fmt.Sprintf("  Last %s at run time", h.Window))
	}
	if !q.From.IsZero() {
		parts = append(parts, "  From "+q.From.String())
	}
	if !q.To.IsZero() {
		parts = append(parts, "  Through "+q.To.String())
	}
	return strings.Join(parts, "\n")
}
