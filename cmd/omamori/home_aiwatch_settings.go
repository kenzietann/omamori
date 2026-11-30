package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/kenzietann/omamori/internal/outbound"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/tui"
	"github.com/kenzietann/omamori/internal/watchconfig"
)

func (b backend) AIWatchSettings() (tui.AIWatchOptions, error) {
	cfg, err := b.nativeDatabase()
	if err != nil {
		return tui.AIWatchOptions{}, err
	}
	s, err := watchconfig.Editable(cfg.DSN)
	if err != nil {
		return tui.AIWatchOptions{}, err
	}
	return tui.AIWatchOptions{Provider: s.Provider, Model: s.Model, MinLevel: s.MinLevel, MaxPerHour: strconv.Itoa(s.MaxPerHour), MaxTokens: strconv.Itoa(s.MaxTokens), MaxTokensPerDay: strconv.Itoa(s.MaxTokensPerDay), WorkflowScope: s.WorkflowScope, Desktop: s.Desktop, WebhookHost: s.WebhookHost}, nil
}
func (b backend) AIWatchHasKey(provider string) bool {
	cfg, err := b.nativeDatabase()
	if err != nil {
		return false
	}
	if provider == "webhook" {
		s, err := watchconfig.Editable(cfg.DSN)
		return err == nil && s.WebhookHost != ""
	}
	return watchconfig.HasKey(cfg.DSN, provider)
}
func (b backend) PreviewAIWatchKey(provider string, value []rune) (string, error) {
	if provider == "webhook" {
		if len(value) == 0 {
			cfg, err := b.AIWatchSettings()
			return cfg.WebhookHost, err
		}
		return watchconfig.WebhookHost(string(value))
	}
	if provider == "ollama" || !watchconfig.Supported(provider) {
		return "", errors.New("select a supported cloud provider")
	}
	return outbound.Destination(provider), nil
}
func (b backend) SaveAIWatchKey(ctx context.Context, provider string, secret []rune) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg, err := b.nativeDatabase()
	if err != nil {
		return err
	}
	if provider == "webhook" {
		return watchconfig.SetWebhook(cfg.DSN, string(secret))
	}
	key := []byte(string(secret))
	defer clear(key)
	return watchconfig.SetKey(cfg.DSN, provider, key)
}
func (b backend) ForgetAIWatchKey(ctx context.Context, provider string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg, err := b.nativeDatabase()
	if err != nil {
		return err
	}
	if provider == "webhook" {
		return watchconfig.ForgetWebhook(cfg.DSN)
	}
	return watchconfig.ForgetKey(cfg.DSN, provider)
}

func (b backend) prepareAIWatchSettings(o tui.AIWatchOptions) (tui.Plan, error) {
	cfg, err := b.nativeDatabase()
	if err != nil {
		return tui.Plan{}, err
	}
	s, err := watchconfig.Editable(cfg.DSN)
	if err != nil {
		return tui.Plan{}, err
	}
	if o.Action == "queue" {
		if !s.Enabled || s.WorkflowScope != watchconfig.NativeInvestigations {
			return tui.Plan{}, errors.New("enable continuous AI review and select Native, sensors and explicitly queued investigations in Review sources first")
		}
		runID := strings.TrimSpace(o.InvestigationRun)
		if runID == "" || len(runID) > 80 || strings.ContainsAny(runID, "\r\n\t ") {
			return tui.Plan{}, errors.New("enter the stored investigation run ID from the report")
		}
		destination := outbound.Destination(s.Provider)
		summary := fmt.Sprintf("Select priority evidence from stored run %s for background review with %s (%s). Eligible records share the automatic daily allowance. Original findings stay in the source run.", runID, s.Model, destination)
		plan := localHomePlan("Queue a saved investigation", summary, func(ctx context.Context) (tui.Result, error) {
			live, err := watchconfig.Load(cfg.DSN)
			if err != nil || live != s {
				return tui.Result{}, watchconfig.ErrChanged
			}
			db, err := store.Open(ctx, cfg)
			if err != nil {
				return tui.Result{}, err
			}
			defer db.Close()
			if s.Provider != "ollama" {
				host, err := b.nativeRunID()
				if err != nil {
					return tui.Result{}, err
				}
				worker, err := db.AIState(ctx, host)
				if err != nil || worker.WorkflowGrant != s.RemoteConsent {
					return tui.Result{}, errors.New("wait for the running collector to apply the cloud review grant before queueing evidence")
				}
				seq, storedAt, err := db.WorkflowSourceReceipt(ctx, runID)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return tui.Result{}, err
				}
				if seq <= worker.WorkflowSourceFence || storedAt.Before(s.RemoteSince) || storedAt.Before(s.WorkflowSince) || storedAt.Before(s.ResumeSince) {
					return tui.Result{}, errors.New("this run predates the current cloud review grant or resume time. Only newly stored evidence is eligible")
				}
			}
			rc, err := db.QueueInvestigation(ctx, runID, "")
			if errors.Is(err, store.ErrInvalid) {
				return tui.Result{}, errors.New("choose a stored detection, patch verification or tool export run")
			}
			if err != nil {
				return tui.Result{}, err
			}
			msg := fmt.Sprintf("Queued %d new evidence items from %d eligible items. Repeated requests reuse existing queue entries.", rc.Added, rc.Eligible)
			if rc.Capped {
				msg += " The review covers at most the first 128 eligible records, highest severity first."
			}
			if rc.Eligible == 0 {
				msg = "This run has no eligible findings for model triage. No model tokens used."
			}
			if rc.AlreadyAnalyzed {
				msg = "This run already has a saved AI assessment. No additional review or token charge."
			}
			return tui.Result{Complete: true, Report: msg + "\nOpen AI monitor for queue status and checked findings."}, nil
		})
		plan.ConsentText = summary
		if s.Provider != "ollama" {
			plan.Local = false
			plan.ConfirmAction = "queue cloud triage"
		}
		return plan, nil
	}
	action := o.Action
	title := "Configure continuous AI review"
	switch action {
	case "", "configure":
		// Editing cost limits or review sources must preserve an operator's pause.
		if o.Provider != s.Provider {
			s.KeyRevision = ""
		}
		s.Provider, s.Model, s.MinLevel = o.Provider, strings.TrimSpace(o.Model), o.MinLevel
		s.Desktop = o.Desktop
		s.WorkflowScope = o.WorkflowScope
		if s.MaxTokensPerDay, err = strconv.Atoi(o.MaxTokensPerDay); err != nil {
			return tui.Plan{}, errors.New("enter a whole number of combined tokens per UTC day")
		}
		if s.MaxPerHour, err = strconv.Atoi(o.MaxPerHour); err != nil {
			return tui.Plan{}, errors.New("enter a whole number of reviews per hour")
		}
		if s.MaxTokens, err = strconv.Atoi(o.MaxTokens); err != nil {
			return tui.Plan{}, errors.New("enter a whole number of output tokens per review")
		}
		if err := s.Validate(); err != nil {
			return tui.Plan{}, err
		}
	case "pause":
		title = "Pause continuous AI review"
		s.Enabled = false
	case "resume":
		title = "Resume continuous AI review"
		s.Enabled = true
	default:
		return tui.Plan{}, errors.New("select an AI monitor configuration action")
	}
	cloud := s.Enabled && s.Provider != "ollama"
	summary := fmt.Sprintf("Store: %s\nProvider: %s · %s\nModel: %s\nUp to %d reviews/hour · %d output tokens/review\nMinimum notification level: %s · Desktop notices: %t", cfg.DSN, s.Provider, outbound.Destination(s.Provider), s.Model, s.MaxPerHour, s.MaxTokens, s.MinLevel, s.Desktop)
	summary += fmt.Sprintf("\nCombined UTC daily allowance: %d input + output tokens\nEvidence scope: %s", s.MaxTokensPerDay, watchconfig.ScopeDescription(s.WorkflowScope))
	if s.WebhookHost != "" {
		summary += "\nGeneric notification webhook: " + s.WebhookHost
	}
	if !s.Enabled {
		summary += "\nBackground AI review is paused. Select Resume AI monitoring when ready. Native collection and local rules continue."
	}
	if cloud {
		if s.KeyRevision, err = watchconfig.KeyRevision(cfg.DSN, s.Provider); err != nil {
			return tui.Plan{}, watchconfig.ErrKey
		}
		summary = "Authorize recurring sanitized host-event reviews at " + outbound.Destination(s.Provider) + " using " + s.Model + ". Approved evidence: " + watchconfig.ScopeDescription(s.WorkflowScope) + ". Selected fields may include times, accounts, IPs, processes, messages and security findings. Only newly ingested eligible evidence after this confirmation may be sent.\n" + summary + "\nThe service uses the private key saved for this provider. Pause AI monitoring to revoke this grant."
	} else if s.Enabled {
		summary += "\nOnly an installed, local Ollama completion model on 127.0.0.1 is eligible. No model downloads or cloud fallback."
	}
	plan := localHomePlan(title, summary, func(ctx context.Context) (tui.Result, error) {
		if err := ctx.Err(); err != nil {
			return tui.Result{}, err
		}
		var err error
		if cloud {
			err = watchconfig.ConfirmRemote(cfg.DSN, s)
		} else {
			err = watchconfig.Save(cfg.DSN, s)
		}
		if err != nil {
			return tui.Result{}, err
		}
		state := "enabled"
		if !s.Enabled {
			state = "paused"
		}
		return tui.Result{Complete: true, Report: "Continuous AI review " + state + ". The running collector reloads this policy.\n" + summary}, nil
	})
	if cloud {
		plan.Local = false
		plan.ConfirmAction = "authorize recurring cloud reviews"
		plan.ConsentText = "Authorize future reviewed evidence transfers from this store to " + outbound.Destination(s.Provider) + "."
	} else {
		plan.ConsentText = "Update the local AI monitor settings."
	}
	return plan, nil
}
