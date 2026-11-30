package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/kenzietann/omamori/internal/kev"
	"github.com/kenzietann/omamori/internal/tui"
)

func (b backend) prepareCatalog(setup tui.Setup) (tui.Plan, error) {
	if setup.Replay {
		return tui.Plan{}, errors.New("catalog downloads cannot be replayed")
	}
	options := setup.Options
	path := kev.CachePath(b.config.OutputBase)
	filter := strings.TrimSpace(options.CatalogFilter)
	const title = "CISA KEV catalog"
	if options.CatalogMode == "cached" {
		plan := localHomePlan(title, "Search the saved catalog at "+path+".", func(ctx context.Context) (tui.Result, error) {
			if err := ctx.Err(); err != nil {
				return tui.Result{}, err
			}
			catalog, err := kev.Load(path)
			if errors.Is(err, os.ErrNotExist) {
				return tui.Result{}, errors.New("no saved KEV catalog yet. Choose Download the latest catalog on the form")
			}
			if err != nil {
				return tui.Result{}, err
			}
			return tui.Result{Complete: true, Report: catalogReport(catalog, filter)}, nil
		})
		plan.ConsentText = "Read the local catalog. The search stays on this computer."
		return plan, nil
	}
	if options.CatalogMode != "" && options.CatalogMode != "refresh" {
		return tui.Plan{}, errors.New("choose a supported catalog source")
	}
	summary := "Download the latest catalog from CISA’s public GitHub mirror. Your search and evidence stay on this computer.\nCache file: " + path
	plan := homePlan(title, summary, func(ctx context.Context, step func(string)) (tui.Result, error) {
		catalog, err := kev.Refresh(ctx, path, b.config.Target, func(received, total int64) {
			if step != nil {
				step(tui.DownloadStep(received, total))
			}
		})
		if err != nil {
			return tui.Result{}, err
		}
		return tui.Result{Complete: true, SavedTo: path, Report: catalogReport(catalog, filter)}, nil
	})
	plan.Local = false
	plan.Download = true
	plan.ConsentText = "Connect to raw.githubusercontent.com to fetch the public catalog."
	plan.Preview = "GET " + kev.URL + "\nValidate the catalog and replace the saved copy at " + path + "."
	return plan, nil
}

func catalogReport(catalog kev.Catalog, filter string) string {
	const limit = 12
	var report, rows strings.Builder
	fmt.Fprintf(&report, "# CISA Known Exploited Vulnerabilities\n\nRelease %s · %s · %d CVEs\n", catalog.Version, catalog.Released, catalog.Count)
	query := strings.ToLower(filter)
	matches := 0
	for _, item := range catalog.Entries {
		if query != "" && !strings.Contains(strings.ToLower(strings.Join([]string{item.CVE, item.Vendor, item.Product, item.Name}, " ")), query) {
			continue
		}
		matches++
		if matches <= limit {
			fmt.Fprintf(&rows, "\n%s · %s · %s %s\n%s\nAction: %s\n", item.CVE, item.Added, item.Vendor, item.Product, item.Name, item.Action)
		}
	}
	if filter != "" {
		fmt.Fprintf(&report, "Search: %s\n", filter)
	}
	if matches == 0 {
		report.WriteString("\nNo matching entries in this release.\n")
	} else {
		fmt.Fprintf(&report, "\nShowing the newest %d of %d matching entries.\n", min(matches, limit), matches)
		report.WriteString(rows.String())
	}
	return report.String()
}
