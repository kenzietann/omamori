package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/kenzietann/omamori/internal/hostsiem"
	"github.com/kenzietann/omamori/internal/hostsource"
	"github.com/kenzietann/omamori/internal/rules"
	"github.com/kenzietann/omamori/internal/tui"
)

func (b backend) prepareHostRules(o tui.Options) (tui.Plan, error) {
	cfg, err := b.nativeDatabase()
	if err != nil {
		return tui.Plan{}, err
	}
	source := hostsource.ID()
	mode := o.HostRuleAction
	if mode == "" || mode == "list" {
		plan := localHomePlan("Host detection rules", "Inspect the configured native rule profile for "+cfg.DSN+".", func(ctx context.Context) (tui.Result, error) {
			profile, err := hostsiem.LoadProfile(cfg.DSN, source)
			if err != nil {
				return tui.Result{}, err
			}
			var report strings.Builder
			fmt.Fprintf(&report, "# Host detection rules\n\n%d enabled rules · %d operator-enabled\nProfile SHA-256: %s\n", len(profile.Set.Rules()), len(profile.Local), profile.Revision)
			local := map[string]bool{}
			for _, r := range profile.Local {
				local[r.Name] = true
			}
			for _, r := range profile.Set.Rules() {
				origin := "built-in"
				if local[r.Name] {
					origin = "operator-enabled"
				}
				fmt.Fprintf(&report, "\n%s · %s · %s\n  %s\n", singleLine(r.Name), r.Level, origin, singleLine(exportText("", r.Title)))
			}
			return tui.Result{Complete: true, Report: report.String()}, nil
		})
		plan.ConsentText = "Read local detection metadata."
		return plan, nil
	}
	var data []byte
	var selected *rules.Rule
	switch mode {
	case "enable":
		path, err := b.expandPath(o.HostRuleFile)
		if err != nil {
			return tui.Plan{}, err
		}
		data, err = hostsiem.ReadRuleFile(path)
		if err != nil {
			return tui.Plan{}, err
		}
		selected, err = rules.ReviewedNativeRule(data)
		if err != nil {
			return tui.Plan{}, err
		}
	case "disable":
		profile, err := hostsiem.LoadProfile(cfg.DSN, source)
		if err != nil {
			return tui.Plan{}, err
		}
		for _, r := range profile.Local {
			if r.Name == o.HostRuleName {
				selected = r
				break
			}
		}
		if selected == nil {
			return tui.Plan{}, errors.New("choose an operator-enabled rule by its exact name. Built-in rules belong to the host profile")
		}
	default:
		return tui.Plan{}, errors.New("choose a rule profile action")
	}
	if b.config.Target != "" {
		if err := checkStoreLocation(cfg, []string{b.config.Target}); err != nil {
			return tui.Plan{}, err
		}
	}
	summary := fmt.Sprintf("Action: %s native rule\nRule: %s · %s\nTitle: %s\nRule SHA-256: %s\nProfile for: %s\nThe running collector checks for a profile update every 15 seconds.", mode, selected.Name, selected.Level, singleLine(exportText("", selected.Title)), selected.SourceDigest, cfg.DSN)
	plan := homePlan("Change host detection rules", summary, func(ctx context.Context, step func(string)) (tui.Result, error) {
		if step != nil {
			step("Checking the registered rules and running the embedded tests")
		}
		profile, err := hostsiem.ApplyRule(ctx, cfg.DSN, source, selected.Name, selected.SourceDigest, data)
		if err != nil {
			return tui.Result{}, err
		}
		return tui.Result{Complete: true, Report: fmt.Sprintf("# Host rule profile saved\n\n%s · %s\nConfigured profile SHA-256: %s\nCompare this digest with Applied rules in Host SIEM status after the collector reloads.\n", mode, selected.Name, profile.Revision)}, nil
	})
	if data != nil {
		lines := strings.Split(string(data), "\n")
		for i, line := range lines {
			lines[i] = exportText("", line)
		}
		plan.Preview = summary + "\n\n" + strings.Join(lines, "\n")
	}
	plan.ConfirmAction = mode + " native rule"
	plan.ConsentText = "Update the local detection profile for future host observations."
	return plan, nil
}
