package tui

import (
	"context"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

type overviewBackend interface{ HostOverview(context.Context) string }
type requestOverviewMsg struct{}
type overviewMsg struct {
	seq  int
	text string
}

func (m Model) atWorkspace() bool {
	return !m.quitting && m.screen == homeScreen && m.step == stepMenu && m.group == "" && !m.menuFiltering
}

// Keep one read in flight. If a workflow changes collection while reading,
// coalesce intervening refreshes into one fresh snapshot after it finishes.
func (m *Model) refreshOverview() tea.Cmd {
	b, ok := m.backend.(overviewBackend)
	if !ok || m.quitting {
		return nil
	}
	if m.overviewCancel != nil {
		m.overviewPending = true
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	m.overviewCancel = cancel
	m.overviewSeq++
	seq := m.overviewSeq
	return func() tea.Msg {
		defer cancel()
		return overviewMsg{seq, b.HostOverview(ctx)}
	}
}

func (m Model) receiveOverview(msg overviewMsg) (tea.Model, tea.Cmd) {
	if m.quitting || m.overviewCancel == nil || m.overviewSeq != msg.seq {
		return m, nil
	}
	m.overviewCancel = nil
	m.overview = strings.TrimSpace(strings.ReplaceAll(safeText(msg.text), "\n", " "))
	if m.overviewPending {
		m.overviewPending = false
		cmd := m.refreshOverview()
		return m, cmd
	}
	return m, nil
}
