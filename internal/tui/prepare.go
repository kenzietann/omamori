package tui

import (
	"context"
	"errors"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// ErrHostReviewProvider means native alerts exist and provider selection may begin.
var ErrHostReviewProvider = errors.New("choose a provider to review native host alerts")

type contextPreparer interface {
	PrepareContext(context.Context, Setup) (Plan, error)
}

// A job identifies one invocation, including when the same form is submitted again.
type preparation struct {
	cancel context.CancelFunc
	start  tea.Cmd
}

type preparedMsg struct {
	job  *preparation
	plan Plan
	err  error
}

type prepareTick struct{ job *preparation }

func preparationTick(job *preparation) tea.Cmd {
	return tea.Tick(spinnerInterval, func(time.Time) tea.Msg { return prepareTick{job} })
}

// The evidence workflows can spend time reading and hashing before a preview exists.
func (m Model) prepareEvidence(setup Setup, pending Defaults) (Model, bool) {
	switch setup.Task {
	case TaskHostRules:
		if setup.Options.HostRuleAction != "enable" && setup.Options.HostRuleAction != "disable" {
			return m, false
		}
	case TaskHostReview, TaskAnalyze, TaskDetect, TaskForensics, TaskForensicsAnalyze, TaskRuleDraft:
	default:
		return m, false
	}
	backend, ok := m.backend.(contextPreparer)
	if !ok {
		return m, false
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &preparation{cancel: cancel}
	job.start = func() tea.Msg {
		plan, err := backend.PrepareContext(ctx, setup)
		return preparedMsg{job, plan, err}
	}
	m.job = job
	m.task = setup.Task
	m.step = stepPreparing
	m.frame = 0
	m.modelTyping = false
	m.setupError = ""
	m.plan = nil
	m.pending = pending
	m.hasPending = pending.ProviderID != ""
	m.forgetKey()
	return m, true
}

func (m Model) preparationCommands() tea.Cmd {
	return tea.Batch(m.job.start, preparationTick(m.job))
}

func (m Model) finishPreparation(msg preparedMsg) Model {
	if m.job != msg.job || m.step != stepPreparing {
		return m
	}
	m.job.cancel()
	m.job = nil
	if m.task == TaskHostReview && errors.Is(msg.err, ErrHostReviewProvider) {
		next := m.startTask(TaskHostReview)
		if next.notice != "" {
			next.setupError = next.notice
			next.notice = ""
			next.step = stepForm
		}
		return next
	}
	if msg.err != nil {
		m.hasPending = false
		m.setupError = msg.err.Error()
		m.step = stepForm
		return m
	}
	m.step = stepConsent
	m.plan = &msg.plan
	m.consentFull = false
	m.consentScroll = 0
	return m
}

func (m Model) preparationView() string {
	lines := []string{m.oneLineHeader(), "", m.accentLine(spinnerFrames[m.frame%len(spinnerFrames)] + " Preparing " + m.menuLabel(m.task))}
	if m.task == TaskHostRules {
		lines = append(lines, "", m.bodyLine("Preparing local rule changes for review."))
	} else if m.task == TaskHostReview {
		lines = append(lines, "", m.bodyLine("Reading recent alerts from the native host store."))
	} else if m.target == "" {
		lines = append(lines, "", m.bodyLine("Preparing local evidence for review."))
	} else {
		lines = append(lines, m.targetLine("Folder: "), "", m.bodyLine("Reading local evidence for the preview."))
	}
	return m.plainPage(lines, m.footer(hint{"esc", "cancel"}, hint{"q", "quit"}))
}
