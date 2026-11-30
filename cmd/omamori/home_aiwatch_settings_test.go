package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/kenzietann/omamori/internal/taskrun"
	"github.com/kenzietann/omamori/internal/tui"
	"github.com/kenzietann/omamori/internal/watchconfig"
)

func TestContinuousConfigRequiresCloudConsentAndPrivateServiceCredential(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	defaults, err := b.AIWatchSettings()
	if err != nil || defaults.Provider != "ollama" || defaults.Model != "auto" || defaults.MaxPerHour != "12" || defaults.MaxTokensPerDay != "120000" || defaults.WorkflowScope != watchconfig.NativeSensors {
		t.Fatal(defaults, err)
	}
	opts := defaults
	opts.Action = "configure"
	opts.Provider = "openai"
	opts.Model = "fixture-remote"
	if _, err := b.prepareAIWatchSettings(opts); !errors.Is(err, watchconfig.ErrKey) {
		t.Fatal(err)
	}
	const key = "synthetic-fixture-key"
	if err := b.SaveAIWatchKey(t.Context(), "openai", []rune(key)); err != nil {
		t.Fatal(err)
	}
	plan, err := b.Prepare(tui.Setup{Task: tui.TaskHostAIConfig, Options: tui.Options{AIWatch: opts}})
	if err != nil || plan.ConfirmAction == "" || plan.Local || !strings.HasPrefix(plan.Summary, "Authorize recurring") || strings.Contains(plan.Preview, key) {
		t.Fatal(plan, err)
	}
	if _, err := plan.Run(t.Context(), nil); !errors.Is(err, taskrun.ErrNotConfirmed) {
		t.Fatal(err)
	}
	cfg, _ := b.nativeDatabase()
	if s, err := watchconfig.Load(cfg.DSN); err != nil || s.Provider != "ollama" {
		t.Fatal("preflight changed daemon", s, err)
	}
	plan.Confirm()
	report, err := plan.Run(t.Context(), nil)
	if err != nil || !report.Complete || strings.Contains(report.Report, key) {
		t.Fatal(report, err)
	}
	s, err := watchconfig.Load(cfg.DSN)
	if err != nil || !s.Enabled || s.RemoteSince.IsZero() {
		t.Fatal(s, err)
	}
	plan, err = b.prepareAIWatchSettings(tui.AIWatchOptions{Action: "pause"})
	if err != nil {
		t.Fatal(err)
	}
	plan.Confirm()
	if _, err := plan.Run(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if s, err := watchconfig.Load(cfg.DSN); err != nil || s.Enabled || !s.RemoteSince.IsZero() {
		t.Fatal(s, err)
	}
	plan, err = b.prepareAIWatchSettings(tui.AIWatchOptions{Action: "resume"})
	if err != nil || plan.ConfirmAction == "" {
		t.Fatal(plan, err)
	}
	if err := b.SaveAIWatchKey(t.Context(), "openai", []rune("rotated-key")); err != nil {
		t.Fatal(err)
	}
	plan.Confirm()
	if _, err := plan.Run(t.Context(), nil); !errors.Is(err, watchconfig.ErrChanged) {
		t.Fatal("stale rotation accepted", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := b.ForgetAIWatchKey(ctx, "openai"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
func TestContinuousConfigShowsOnlyWebhookOrigin(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	hook := []rune("https://notify.example.test/a/SECRET?token=HIDDEN")
	host, err := b.PreviewAIWatchKey("webhook", hook)
	if err != nil || host != "notify.example.test" {
		t.Fatal(host, err)
	}
	if err := b.SaveAIWatchKey(t.Context(), "webhook", hook); err != nil {
		t.Fatal(err)
	}
	o, err := b.AIWatchSettings()
	if err != nil || o.WebhookHost != host || !b.AIWatchHasKey("webhook") {
		t.Fatal(o, err)
	}
	plan, err := b.prepareAIWatchSettings(o)
	if err != nil || strings.Contains(plan.Preview, "SECRET") || strings.Contains(plan.Preview, "HIDDEN") || !strings.Contains(plan.Preview, host) {
		t.Fatal(plan, err)
	}
	if err := b.ForgetAIWatchKey(t.Context(), "webhook"); err != nil || b.AIWatchHasKey("webhook") {
		t.Fatal(err)
	}
}

func TestChangingLimitsKeepsBackgroundInferencePaused(t *testing.T) {
	b := homeBackend(t, t.TempDir(), nil)
	apply := func(o tui.AIWatchOptions) {
		t.Helper()
		p, err := b.prepareAIWatchSettings(o)
		if err != nil {
			t.Fatal(err)
		}
		p.Confirm()
		if _, err := p.Run(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
	}
	apply(tui.AIWatchOptions{Action: "pause"})
	opt, err := b.AIWatchSettings()
	if err != nil {
		t.Fatal(err)
	}
	opt.MaxTokensPerDay = "500"
	apply(opt)
	cfg, _ := b.nativeDatabase()
	s, err := watchconfig.Load(cfg.DSN)
	if err != nil || s.Enabled || s.MaxTokensPerDay != 500 {
		t.Fatal(s, err)
	}
	apply(tui.AIWatchOptions{Action: "resume"})
	s, err = watchconfig.Load(cfg.DSN)
	if err != nil || !s.Enabled || s.ResumeSince.IsZero() || s.MaxTokensPerDay != 500 {
		t.Fatal(s, err)
	}
}
