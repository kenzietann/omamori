package tui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

type watchUIFixture struct {
	*fakeBackend
	snap          MonitorSnapshot
	reads, acks   int
	pages         []int
	savedProvider string
	credential    []rune
	forgot        bool
	previewErr    error
}

func (b *watchUIFixture) HostMonitor(ctx context.Context, page int) (MonitorSnapshot, error) {
	b.reads++
	b.pages = append(b.pages, page)
	if page == 0 {
		s := b.snap
		s.Findings = nil
		return s, nil
	}
	if page == 2 {
		return MonitorSnapshot{State: "ready", Findings: []MonitorFinding{{ID: "f2", Title: "Older observation", Severity: "low", Origin: "rule match"}}}, nil
	}
	s := b.snap
	s.Findings = slices.Clone(b.snap.Findings)
	return s, nil
}
func (b *watchUIFixture) AcknowledgeHostFinding(ctx context.Context, id string) error {
	b.acks++
	for i := range b.snap.Findings {
		if b.snap.Findings[i].ID == id {
			b.snap.Findings[i].Acknowledged = true
			b.snap.Unread = 0
			return nil
		}
	}
	return errors.New("unknown finding")
}
func (b *watchUIFixture) AIWatchSettings() (AIWatchOptions, error) {
	return AIWatchOptions{Provider: "ollama", Model: "auto", MinLevel: "medium", MaxPerHour: "60", MaxTokens: "768", Desktop: true, WebhookHost: "alerts.example.test"}, nil
}
func (b *watchUIFixture) AIWatchHasKey(p string) bool { return p == "webhook" || p == b.savedProvider }
func (b *watchUIFixture) PreviewAIWatchKey(p string, secret []rune) (string, error) {
	if p == "webhook" {
		return "alerts.example.test", b.previewErr
	}
	return p, b.previewErr
}
func (b *watchUIFixture) SaveAIWatchKey(ctx context.Context, p string, key []rune) error {
	b.savedProvider = p
	b.credential = slices.Clone(key)
	return nil
}
func (b *watchUIFixture) ForgetAIWatchKey(ctx context.Context, p string) error {
	b.savedProvider = p
	b.forgot = true
	return nil
}
func monitorFixture() *watchUIFixture {
	return &watchUIFixture{fakeBackend: &fakeBackend{runner: finishedRunner("ok", true)}, snap: MonitorSnapshot{State: "waiting_for_model", Detail: "Waiting for an installed model", Provider: "ollama", Model: "auto", Unread: 1, Pending: 2, More: true, Findings: []MonitorFinding{{ID: "test-finding", Severity: "high", Origin: "AI hypothesis", Title: "Unexpected account activity", Reason: "Repeated failures before login", Created: time.Unix(100, 0), Evidence: []MonitorEvidence{{ID: "e1", Ref: "journal:once", Source: "journal", Summary: "sshd failed login"}}}}}}
}
func runMonitorRead(t *testing.T, m Model, cmd tea.Cmd) Model {
	t.Helper()
	if cmd == nil {
		t.Fatal("monitor read missing")
	}
	msg := cmd()
	next, _ := m.Update(msg) // refresh timer deliberately left to Bubble Tea in production.
	return next.(Model)
}
func TestMonitorHomeInboxEvidenceAndDurableAcknowledgement(t *testing.T) {
	b := monitorFixture()
	m := sized(New("", b, Defaults{}), 46, 16)
	init := m.Init()
	if init == nil || b.reads != 0 {
		t.Fatal("blocking startup")
	}
	next, read := m.Update(init())
	m = runMonitorRead(t, next.(Model), read)
	m.overview = "Host collection · active"
	m.watchState = "Active"
	for _, want := range []string{"AI · 1 new · waiting for model", "Host SIEM", "Settings", "Quit"} {
		if !strings.Contains(m.View(), want) {
			t.Fatal(want, m.View())
		}
	}
	if strings.Count(m.View(), "\n")+1 > 16 {
		t.Fatal("home overflow", m.View())
	}
	next, read = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = runMonitorRead(t, next.(Model), read)
	if !slices.Equal(b.pages, []int{0, 1}) {
		t.Fatal(b.pages)
	}
	if !strings.Contains(m.View(), "esc: back") || !strings.Contains(m.View(), "c: setup") {
		t.Fatal(m.View())
	}
	if b.acks != 0 || !strings.Contains(m.View(), "Unexpected account activity") || !strings.Contains(m.View(), "AI · Unexpected") {
		t.Fatal(m.View())
	}
	m, _ = press(t, m, "enter")
	if !strings.Contains(m.View(), "Repeated failures before login") || !strings.Contains(m.View(), "journal:once") {
		t.Fatal(m.View())
	}
	next, ack := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = next.(Model)
	if !strings.Contains(m.View(), "Saving acknowledgement") || b.acks != 0 {
		t.Fatal(m.View())
	}
	next, read = m.Update(ack())
	m = runMonitorRead(t, next.(Model), read)
	if b.acks != 1 || !strings.Contains(m.View(), "Acknowledged") {
		t.Fatal(m.View())
	}
	m, _ = press(t, m, "esc")
	next, read = m.Update(tea.KeyMsg{Type: tea.KeyRight})
	m = runMonitorRead(t, next.(Model), read)
	if !strings.Contains(m.View(), "Older observation") || !strings.Contains(m.View(), "Page 2") {
		t.Fatal(m.View())
	}
}

func TestMonitorSettingsAndMaskedWebhookConsent(t *testing.T) {
	const secret = "https://alerts.example.test/private-route?token=fixturekey"
	b := monitorFixture()
	m := sized(New("", b, Defaults{}), 46, 16).editAIWatch()
	if o := m.aiWatchOptions(); o.Provider != "ollama" || o.Model != "auto" || o.MaxPerHour != "60" || !o.Desktop || o.MaxTokens != "768" {
		t.Fatal(o)
	}
	m = choose(t, m, "aiWatchProvider", "openai")
	if m.aiWatchOptions().Model != "" {
		t.Fatal("remote switch reused automatic local model")
	}
	m, _ = press(t, m, "enter")
	if m.formFields()[m.formCursor].key != "aiWatchModel" {
		t.Fatal("no focus on required remote model")
	}
	m = choose(t, m, "aiWatchAction", "hook-save")
	m, _ = press(t, m, "enter")
	m = typeText(t, m, secret)
	if m.step != stepAIKey || strings.Contains(m.View(), "private-route") {
		t.Fatal(m.View())
	}
	m, _ = press(t, m, "enter")
	if !strings.Contains(m.View(), "alerts.example.test") || !strings.Contains(m.View(), "ctrl+y") || strings.Contains(m.View(), "private-route") {
		t.Fatal(m.View())
	}
	m, _ = press(t, m, "enter")
	if b.savedProvider != "" {
		t.Fatal("ordinary Enter authorized outbound notifications")
	}
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlY})
	m = next.(Model)
	next, _ = m.Update(cmd())
	m = next.(Model)
	if b.savedProvider != "webhook" || string(b.credential) != secret || m.aiKey != nil || !strings.Contains(m.View(), "Notification hook saved") {
		t.Fatal(m.View())
	}
	if strings.Contains(m.Printed(), secret) {
		t.Fatal("credential leaked into transcript")
	}
	for _, v := range m.formValues {
		if strings.Contains(v, "private-route") {
			t.Fatal("credential stored in ordinary form values")
		}
	}
	m = choose(t, m, "aiWatchAction", "hook-forget")
	m, _ = press(t, m, "enter")
	m, _ = press(t, m, "esc")
	if b.forgot {
		t.Fatal("cancellation forgot a credential")
	}
}

func TestMonitorIgnoresLateReadAndPreservesSelectedFinding(t *testing.T) {
	b := monitorFixture()
	m := New("", b, Defaults{})
	m, first := m.openMonitor()
	stale := first()
	b.snap.Findings[0].Title = "Updated title"
	second := m.readMonitor()
	m = runMonitorRead(t, m, second)
	next, _ := m.Update(stale)
	m = next.(Model)
	if m.monitor.snapshot.Findings[0].Title != "Updated title" {
		t.Fatal("stale read replaced last result")
	}
	m, _ = press(t, m, "enter")
	b.snap.Findings = []MonitorFinding{{ID: "different", Title: "Another event"}}
	read := m.readMonitor()
	m = runMonitorRead(t, m, read)
	if m.monitor.detail.ID != "test-finding" {
		t.Fatal("refresh switched the open evidence")
	}
}

func TestAckCompletionCannotLabelAnotherFinding(t *testing.T) {
	b := monitorFixture()
	m := New("", b, Defaults{})
	m.step = stepMonitor
	m.monitor.detail = &MonitorFinding{ID: "other", Severity: "medium", Title: "Different finding"}
	m.monitor.ackID = "first"
	next, _ := m.Update(monitorAck{id: "first"})
	m = next.(Model)
	if m.monitor.detail.Acknowledged || m.monitor.feedback != "" || strings.Contains(m.View(), "Acknowledged") {
		t.Fatal("wrong finding acknowledged", m.View())
	}
	m.stopWork()
}

func TestMonitorCaseHandoffPreservesSelectionAndScopesTheForm(t *testing.T) {
	b := monitorFixture()
	m := New("", b, Defaults{})
	m.step = stepMonitor
	m.monitor.detail = &MonitorFinding{ID: "fixture-alert", RunID: "fixture-run", Title: "Activity", Severity: "medium"}
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	m = next.(Model)
	if m.step != stepForm || m.formValue("caseAction") != "attach" || m.formValue("caseRun") != "fixture-run" || m.formValue("caseAlert") != "fixture-alert" || m.formValue("caseID") != "" {
		t.Fatal(m.View())
	}
	m, _ = press(t, m, "esc")
	if m.step != stepMonitor || m.monitor.detail.ID != "fixture-alert" {
		t.Fatal("lost finding")
	}
	m.stopWork()
}

func TestChangingWatchProviderAdjustsDefaultBudgetsAndPreservesCustomLimits(t *testing.T) {
	m := sized(New("", monitorFixture(), Defaults{}), 50, 18).editAIWatch()
	m.setField("aiWatchRate", "12")
	m.setField("watchDaily", "120000")
	m.setField("workflowScope", "native+sensors")
	m = choose(t, m, "aiWatchProvider", "openai")
	if o := m.aiWatchOptions(); o.MaxPerHour != "4" || o.MaxTokensPerDay != "24000" || o.WorkflowScope != "native" || o.Model != "" {
		t.Fatal(o)
	}
	m.setField("aiWatchRate", "2")
	m.setField("watchDaily", "8000")
	m = choose(t, m, "aiWatchProvider", "ollama")
	if o := m.aiWatchOptions(); o.MaxPerHour != "2" || o.MaxTokensPerDay != "8000" || o.Model != "auto" {
		t.Fatal(o)
	}
}
