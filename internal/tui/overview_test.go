package tui

import (
	"context"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

type statusBackend struct {
	*fakeBackend
	calls int
}

func (b *statusBackend) HostOverview(context.Context) string {
	b.calls++
	return "Host collection · open Host SIEM to set up"
}

func TestWorkspaceReadsOverviewOnEntryAndReturnWithoutBlockingOrPolling(t *testing.T) {
	b := &statusBackend{fakeBackend: &fakeBackend{}}
	m := sized(New("", b, Defaults{}), 46, 16)
	start := m.Init()
	if start == nil || b.calls != 0 {
		t.Fatal("startup blocked on status")
	}
	m = settle(m, start)
	if b.calls != 1 || !strings.Contains(m.View(), "Host collection · open Host SIEM to set up") {
		t.Fatal(m.View(), b.calls)
	}
	m.watchState, m.watchSource = "Active", "eve.jsonl"
	view := m.View()
	for _, item := range workspaces {
		if !strings.Contains(view, item.label) {
			t.Fatal("hidden workspace item", item.label, view)
		}
	}
	if strings.Count(view, "\n")+1 > 16 {
		t.Fatal("home exceeds terminal height", view)
	}
	m = m.WithVersion("fixture")
	for i := 0; i < 4; i++ {
		_ = m.View()
		m = sized(m, 46, 16)
	}
	if b.calls != 1 {
		t.Fatal("render or resize reread status")
	}
	m = typeText(t, m, "/KEV")
	if strings.Contains(m.View(), "Host collection") || !strings.Contains(m.View(), "CISA KEV") {
		t.Fatal(m.View())
	}
	m, cmd := press(t, m, "esc")
	m = settle(m, cmd)
	if b.calls != 2 {
		t.Fatal("return did not refresh", b.calls)
	}
	m.cursor = 1
	m, _ = press(t, m, "enter")
	m, cmd = press(t, m, "esc")
	m = settle(m, cmd)
	if b.calls != 3 {
		t.Fatal("workspace back did not refresh", b.calls)
	}
}

func TestOverviewCoalescesInFlightReadsAndDiscardsResultsAfterQuit(t *testing.T) {
	b := &statusBackend{fakeBackend: &fakeBackend{}}
	m := New("", b, Defaults{})
	next, read := m.Update(m.Init()())
	m = next.(Model)
	if read == nil || m.refreshOverview() != nil || !m.overviewPending {
		t.Fatal("overlapping read was started")
	}
	next, rerun := m.Update(read())
	m = next.(Model)
	if rerun == nil || b.calls != 1 {
		t.Fatal("pending read lost", b.calls)
	}
	msg := rerun()
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	m = next.(Model)
	next, _ = m.Update(msg)
	m = next.(Model)
	if b.calls != 2 || !m.quitting || m.overviewCancel != nil {
		t.Fatal("late status after quit", b.calls)
	}
}

func TestNativeCompletionRefreshesCachedStatusWhileReadingResults(t *testing.T) {
	b := &statusBackend{fakeBackend: &fakeBackend{}}
	m := New("", b, Defaults{})
	m.screen, m.task, m.running, m.cancel = runScreen, TaskHostSIEM, true, func() {}
	next, cmd := m.Update(doneMsg{run: m.runID, result: Result{Complete: true, Report: "ready"}})
	m = settle(next.(Model), cmd)
	if b.calls != 1 || m.overview == "" || m.screen != runScreen {
		t.Fatal("native completion lost status or results", m.screen, b.calls)
	}
}
