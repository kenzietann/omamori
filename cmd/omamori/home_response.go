package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/sanitizer"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
)

const (
	casePageSize      = 25
	responseChecklist = "Response checklist\n" +
		"[ ] Preserve evidence and record its location and hashes.\n" +
		"[ ] Validate the alert and identify affected assets and accounts.\n" +
		"[ ] Record the containment decision, approver and time.\n" +
		"[ ] Verify remediation and recovery, then document lessons learned."
)

func (b backend) prepareResponse(options tui.Options) (tui.Plan, error) {
	input := options.Case
	title := "Incident cases"
	var summary string
	var work func(context.Context, *store.DB) (tui.Result, error)
	switch input.Action {
	case "", "list", "open":
		page, err := resultsPage(input.Page)
		if err != nil {
			return tui.Plan{}, err
		}
		offset := (page - 1) * casePageSize
		if input.Action == "open" {
			if input.ID == "" {
				return tui.Plan{}, errors.New("enter the ID from Find cases")
			}
			summary = fmt.Sprintf("Read case %s and page %d of its evidence timeline.", input.ID, page)
			work = func(ctx context.Context, db *store.DB) (tui.Result, error) {
				return openResponseCase(ctx, db, input.ID, page, offset)
			}
		} else {
			summary = fmt.Sprintf("List page %d of cases, ordered by last update.", page)
			if input.Search != "" {
				summary += "\nSearch title and notes for " + input.Search
			}
			work = func(ctx context.Context, db *store.DB) (tui.Result, error) {
				return findResponseCases(ctx, db, input.Search, page, offset)
			}
		}
	case "create":
		if strings.TrimSpace(input.Title) == "" {
			return tui.Plan{}, errors.New("give the case a title")
		}
		summary = "Create an open case with the response checklist.\nTitle: " + input.Title
		if input.Note != "" {
			summary += "\nOpening observation: " + input.Note
		}
		work = func(ctx context.Context, db *store.DB) (tui.Result, error) {
			notes := responseChecklist
			if input.Note != "" {
				now, _, _ := b.readTime()
				notes += "\n\n" + now.UTC().Format(time.RFC3339) + "  " + input.Note
			}
			c, err := db.CreateCase(ctx, store.CaseInput{Title: input.Title, Notes: notes})
			if err != nil {
				return tui.Result{}, err
			}
			return tui.Result{Complete: true, CaseID: c.ID, CaseVersion: c.Version, Report: caseSummary(c)}, nil
		}
	case "update":
		version, err := strconv.Atoi(input.Version)
		if input.ID == "" || err != nil || version < 1 || strings.TrimSpace(input.Note) == "" {
			return tui.Plan{}, errors.New("enter a case ID, its current version and a response note")
		}
		summary = fmt.Sprintf("Append a timestamped note to %s, version %d.\nNote: %s", input.ID, version, input.Note)
		if input.Status != "" {
			summary += "\nSet status to " + input.Status + "."
		}
		work = func(ctx context.Context, db *store.DB) (tui.Result, error) {
			c, err := db.GetCase(ctx, input.ID)
			if err != nil {
				return tui.Result{}, err
			}
			if c.Version != version {
				return tui.Result{}, caseVersionError()
			}
			status := c.Status
			if input.Status != "" {
				status = input.Status
			}
			now, _, _ := b.readTime()
			note := now.UTC().Format(time.RFC3339) + "  [" + status + "] " + strings.TrimSpace(input.Note)
			notes := strings.TrimSpace(c.Notes + "\n\n" + note)
			c, err = db.UpdateCase(ctx, c.ID, version, store.CaseInput{Title: c.Title, Notes: notes, Status: status})
			if errors.Is(err, store.ErrConflict) {
				return tui.Result{}, caseVersionError()
			}
			if err != nil {
				return tui.Result{}, err
			}
			return tui.Result{Complete: true, CaseID: c.ID, CaseVersion: c.Version, Report: caseSummary(c)}, nil
		}
	case "attach":
		if input.ID == "" || input.RunID == "" || input.AlertID == "" {
			return tui.Plan{}, errors.New("enter the case ID, run ID and alert ID")
		}
		summary = fmt.Sprintf("Link alert %s from run %s to case %s.", input.AlertID, input.RunID, input.ID)
		work = func(ctx context.Context, db *store.DB) (tui.Result, error) {
			if err := db.AddCaseAlert(ctx, input.ID, input.RunID, input.AlertID); err != nil {
				return tui.Result{}, err
			}
			return tui.Result{Complete: true, CaseID: input.ID, Report: "Linked alert " + input.RunID + "/" + input.AlertID + " to case " + input.ID + "."}, nil
		}
	default:
		return tui.Plan{}, errors.New("choose an incident case action")
	}
	summary, _ = (&sanitizer.Sanitizer{}).Sanitize(summary)
	return b.prepareStorePlan(title, summary, input.Action == "create", work)
}

func caseVersionError() error {
	return fmt.Errorf("%w. Open the case again and review the latest notes and version before updating", store.ErrConflict)
}

func caseSummary(c store.Case) string {
	return fmt.Sprintf("# %s\n\nCase ID: %s\nStatus: %s\nVersion: %d\nLinked alerts: %d\nLast update: %s\n\n%s",
		singleLine(c.Title), c.ID, c.Status, c.Version, len(c.Alerts), c.Updated.UTC().Format(time.RFC3339), c.Notes)
}

func findResponseCases(ctx context.Context, db *store.DB, text string, page, offset int) (tui.Result, error) {
	cases, err := db.ListCases(ctx, store.Query{Text: text, Limit: casePageSize + 1, Offset: offset})
	if err != nil {
		return tui.Result{}, err
	}
	var report strings.Builder
	fmt.Fprintf(&report, "# Incident cases · page %d\n", page)
	if len(cases) == 0 {
		report.WriteString("\nNo cases on this page. Use Find cases to change the search, or Create a response case to open one.")
	}
	for _, c := range cases[:min(len(cases), casePageSize)] {
		fmt.Fprintf(&report, "\n%s  %s  [v%d · %s · %d linked alerts]\n  %s\n", c.ID, singleLine(c.Title), c.Version, c.Status, len(c.Alerts), c.Updated.UTC().Format(time.RFC3339))
	}
	if len(cases) > casePageSize {
		fmt.Fprintf(&report, "\nContinue on page %d.", page+1)
	}
	return tui.Result{Complete: true, Report: report.String()}, nil
}

func openResponseCase(ctx context.Context, db *store.DB, id string, page, offset int) (tui.Result, error) {
	c, err := db.GetCase(ctx, id)
	if err != nil {
		return tui.Result{}, err
	}
	entries, err := db.Timeline(ctx, store.Query{CaseID: id, Limit: casePageSize + 1, Offset: offset})
	if err != nil {
		return tui.Result{}, err
	}
	var report strings.Builder
	report.WriteString(caseSummary(c))
	if page == 1 {
		receipts, err := db.CaseReceipts(ctx, id, 6, 0)
		if err != nil {
			return tui.Result{}, err
		}
		if len(receipts) > 0 {
			report.WriteString("\n\n## Device response timeline · latest first\n")
			for _, r := range receipts[:min(5, len(receipts))] {
				report.WriteString("\n" + receiptText(r) + "\n")
			}
			if len(receipts) > 5 {
				report.WriteString("\nOpen Defender containment → Case action receipts for earlier actions.\n")
			}
		}
	}
	fmt.Fprintf(&report, "\n\n## Evidence timeline · page %d\n", page)
	if len(entries) == 0 {
		report.WriteString("\nNo linked evidence on this page.")
	}
	for _, e := range entries[:min(len(entries), casePageSize)] {
		var label, timeBasis string
		if e.Alert != nil {
			label, timeBasis = e.Alert.Title, e.Alert.Group["time_basis"]
		} else if e.Event != nil {
			label, timeBasis = e.Event.Source+" "+e.Event.Ref, e.Event.Fields["time_basis"]
		}
		if timeBasis != "" {
			timeBasis = " (" + singleLine(timeBasis) + ")"
		}
		fmt.Fprintf(&report, "\n%s%s  %s  %s/%s  %s", e.Time.UTC().Format(time.RFC3339), timeBasis, e.Kind, e.RunID, e.ID, singleLine(label))
	}
	if len(entries) > casePageSize {
		fmt.Fprintf(&report, "\n\nContinue on page %d.", page+1)
	}
	return tui.Result{Complete: true, CaseID: c.ID, CaseVersion: c.Version, Report: report.String()}, nil
}
