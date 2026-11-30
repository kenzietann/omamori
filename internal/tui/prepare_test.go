package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

type evidenceBackend struct {
	*fakeBackend
	prepare func(context.Context, Setup) (Plan, error)
}

func (b evidenceBackend) PrepareContext(ctx context.Context, setup Setup) (Plan, error) {
	return b.prepare(ctx, setup)
}

func TestEvidencePreparationCancelsAndIgnoresStalePlans(t *testing.T) {
	started := make(chan struct{})
	b := evidenceBackend{fakeBackend: &fakeBackend{}, prepare: func(ctx context.Context, setup Setup) (Plan, error) {
		if setup.Task != TaskDetect {
			return Plan{}, errors.New("wrong workflow")
		}
		close(started)
		<-ctx.Done()
		return Plan{Title: "stale"}, nil
	}}
	m := New("/evidence", b, Defaults{}).openForm(TaskDetect)
	m, cmd := press(t, m, "enter")
	if cmd == nil || m.step != stepPreparing || !strings.Contains(m.View(), "Preparing Detect") {
		t.Fatalf("preparing view: %s", m.View())
	}
	job := m.job
	finished := make(chan tea.Msg, 1)
	go func() { finished <- job.start() }()
	<-started
	m, _ = press(t, m, "esc")
	if m.step != stepForm || m.job != nil || !strings.Contains(m.View(), "Preparation cancelled") {
		t.Fatalf("cancel view: %s", m.View())
	}
	m, _ = press(t, m, "enter")
	if m.job == job {
		t.Fatal("a retry reused its cancelled job")
	}
	updated, _ := m.Update(<-finished)
	m = updated.(Model)
	if m.step != stepPreparing || m.plan != nil || m.job == job {
		t.Fatal("a late result replaced a newer preparation")
	}
	m, _ = press(t, m, "q")
	if m.job != nil || !m.quitting {
		t.Fatal("quit retained a preparation")
	}
}

func TestEvidencePreparationFinishesAtConfirmation(t *testing.T) {
	b := evidenceBackend{fakeBackend: &fakeBackend{choices: []Choice{savedChoice}}, prepare: func(ctx context.Context, setup Setup) (Plan, error) {
		if setup.ProviderID != "openai" || setup.Model != "gpt-x" || setup.Task != TaskAnalyze {
			return Plan{}, errors.New("wrong provider setup")
		}
		return Plan{Title: "Analyze", Summary: "Read 3 alerts.", Confirm: func() { t.Fatal("preparation confirmed a run") }}, nil
	}}
	m := New("/evidence", b, Defaults{ProviderID: "openai", Model: "gpt-x"}).openForm(TaskAnalyze)
	m, cmd := press(t, m, "enter")
	if m.step != stepPreparing {
		t.Fatal("analyze did not start asynchronously")
	}
	m = settle(m, cmd)
	if m.step != stepConsent || m.job != nil || !m.hasPending || !strings.Contains(m.View(), "Read 3 alerts.") {
		t.Fatalf("preview: %s", m.View())
	}
}

func TestNativeReviewChecksForEvidenceBeforeAskingForCredentials(t *testing.T) {
	b := evidenceBackend{fakeBackend: &fakeBackend{}, prepare: func(_ context.Context, s Setup) (Plan, error) {
		if s.Task != TaskHostReview || s.Options.HostAction != "review" || s.ProviderID != "" {
			t.Fatalf("unexpected local check: %+v", s)
		}
		return Plan{Local: true, Title: "Review host alerts", Summary: "No recent alerts"}, nil
	}}
	m := New("", b, Defaults{}).openForm(TaskHostReview)
	m, cmd := press(t, m, "enter")
	m = settle(m, cmd)
	if m.step != stepConsent || !m.plan.Local || m.plan.Summary != "No recent alerts" {
		t.Fatal(m.View())
	}

	b.choices = []Choice{localChoice}
	b.prepare = func(_ context.Context, s Setup) (Plan, error) {
		if s.ProviderID == "" {
			return Plan{}, ErrHostReviewProvider
		}
		return Plan{ConsentText: "Preview before sending", Preview: "bounded request"}, nil
	}
	m, cmd = press(t, New("", b, Defaults{}).openForm(TaskHostReview), "enter")
	m = settle(m, cmd)
	if m.step != stepProvider {
		t.Fatal(m.View())
	}
}
