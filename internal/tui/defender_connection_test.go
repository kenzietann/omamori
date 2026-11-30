package tui

import (
	tea "github.com/charmbracelet/bubbletea"
	"slices"
	"strings"
	"testing"
)

type memoryDefenderBackend struct {
	*fakeBackend
	secret []rune
}

func (b *memoryDefenderBackend) DefenderConnection() (string, string, string) {
	if len(b.secret) != 0 {
		return "session", "tenant", "app"
	}
	return "not configured", "", ""
}
func (b *memoryDefenderBackend) SetDefenderSession(_, _ string, s []rune) (Backend, error) {
	clear(b.secret)
	b.secret = slices.Clone(s)
	return b, nil
}
func (b *memoryDefenderBackend) ForgetDefenderSession() Backend {
	clear(b.secret)
	b.secret = nil
	return b
}
func TestCancelledDefenderDraftAndQuitClearSensitiveBuffers(t *testing.T) {
	const draft = "temporary-edit-secret-with-q"
	b := &memoryDefenderBackend{fakeBackend: &fakeBackend{}, secret: []rune("previous")}
	old := b.secret
	m := New("/evidence", b, Defaults{}).openSettings().editDefenderConnection()
	m = pressType(t, pressType(t, m, tea.KeyEnter), tea.KeyEnter)
	m = typeText(t, m, draft)
	raw := m.defenderDraft.fields[2]
	if len(m.formValues) != 0 || string(raw) != draft || strings.Contains(m.Printed()+m.View(), draft) {
		t.Fatal("credential leaked into generic state or display")
	}
	m = pressType(t, m, tea.KeyBackspace)
	if raw[len(raw)-1] != 0 {
		t.Fatal("deleted character was retained")
	}
	m = pressType(t, m, tea.KeyEsc)
	if m.defenderDraft != nil || string(b.secret) != "previous" {
		t.Fatal("cancel changed the originally configured connection")
	}
	for _, r := range raw {
		if r != 0 {
			t.Fatal("cancel did not clear the draft")
		}
	}
	m = m.editDefenderConnection()
	m = pressType(t, pressType(t, m, tea.KeyEnter), tea.KeyEnter)
	m = typeText(t, m, "new-discarded-value")
	raw = m.defenderDraft.fields[2]
	m = pressType(t, m, tea.KeyCtrlC)
	if m.defenderDraft != nil || !m.quitting || len(b.secret) != 0 {
		t.Fatal("quit retained Defender state")
	}
	for _, r := range append(raw, old...) {
		if r != 0 {
			t.Fatal("quit retained credential characters")
		}
	}
}
