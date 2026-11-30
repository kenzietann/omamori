package tui

import (
	"strings"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
)

// A backend can offer session-scoped Defender overrides independently of saved AI settings.
type defenderSettings interface {
	DefenderConnection() (source, tenant, app string)
	SetDefenderSession(tenant, app string, secret []rune) (Backend, error)
	ForgetDefenderSession() Backend
}

type defenderDraft struct {
	cursor int
	fields [3][]rune
}

var defenderFieldLabels = [...]string{"Tenant ID", "Application (client) ID", "Client secret (hidden)"}

func (m Model) editDefenderConnection() Model {
	_, tenant, app := m.backend.(defenderSettings).DefenderConnection()
	// Allocate the secret buffer once. Backspacing, cancelling and submitting clear it in place.
	m.defenderDraft = &defenderDraft{fields: [3][]rune{[]rune(tenant), []rune(app), make([]rune, 0, 4096)}}
	m.notice, m.setupError = "", ""
	m.step = stepDefenderConnection
	return m
}

func (m *Model) clearDefenderDraft() {
	if draft := m.defenderDraft; draft != nil {
		for i, field := range draft.fields {
			clear(field)
			draft.fields[i] = nil
		}
		m.defenderDraft = nil
	}
}

func (m Model) handleDefenderConnection(msg tea.KeyMsg) Model {
	d := m.defenderDraft
	if d == nil {
		m.step = stepSettings
		return m
	}
	field := d.fields[d.cursor]
	switch msg.Type {
	case tea.KeyEsc:
		m.clearDefenderDraft()
		m.step, m.setupError = stepSettings, ""
	case tea.KeyTab, tea.KeyDown:
		d.cursor = moveDown(d.cursor, len(d.fields))
	case tea.KeyShiftTab, tea.KeyUp:
		d.cursor = moveUp(d.cursor, len(d.fields))
	case tea.KeyEnter:
		if len(field) == 0 {
			m.setupError = "Enter " + strings.ToLower(defenderFieldLabels[d.cursor]) + "."
			return m
		}
		if d.cursor < 2 {
			d.cursor++
			m.setupError = ""
			return m
		}
		changed, err := m.backend.(defenderSettings).SetDefenderSession(string(d.fields[0]), string(d.fields[1]), d.fields[2])
		if err != nil {
			m.setupError = err.Error()
			return m
		}
		m.backend = changed
		m.clearDefenderDraft()
		m.step, m.setupError, m.notice = stepSettings, "", "Defender credentials set for this session."
	case tea.KeyCtrlU:
		clear(field)
		d.fields[d.cursor] = field[:0]
		m.setupError = ""
	case tea.KeyBackspace:
		if len(field) > 0 {
			field[len(field)-1] = 0
			d.fields[d.cursor] = field[:len(field)-1]
		}
		m.setupError = ""
	case tea.KeySpace, tea.KeyRunes:
		typed := msg.Runes
		if msg.Type == tea.KeySpace {
			typed = []rune{' '}
		}
		limit := 80
		if d.cursor == 2 {
			limit = cap(field)
		}
		if len(field)+len(typed) > limit {
			m.setupError = "This value is too long."
			return m
		}
		for _, r := range typed {
			if !unicode.IsControl(r) && !unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
				field = append(field, r)
			}
		}
		d.fields[d.cursor] = field
		m.setupError = ""
	}
	return m
}

func (m Model) defenderConnectionView() string {
	d := m.defenderDraft
	if d == nil {
		return ""
	}
	lines := []string{m.oneLineHeader(), "", m.accentLine("Defender connection"), m.dimLine("Use application credentials for this session."), ""}
	for i, label := range defenderFieldLabels {
		var value string
		if i == 2 {
			value = strings.Repeat("•", min(24, len(d.fields[i])))
		} else {
			value = string(d.fields[i])
		}
		mark, style := idleMarker, styleBody
		if d.cursor == i {
			mark, style = selectMarker, styleSelected
			value += "_"
		}
		lines = append(lines, m.dimLine(label), style.Render(m.truncate(mark+value, 0)))
	}
	if m.setupError != "" {
		lines = append(lines, m.warnLine(m.setupError))
	}
	action := "next"
	if d.cursor == 2 {
		action = "use for session"
	}
	return m.plainPage(lines, m.actionFooter([]hint{{"enter", action}, {"esc", "cancel"}, {"tab", "field"}, {"ctrl+u", "clear"}}, []hint{{"↵", action}, {"esc", "cancel"}, {"tab", "field"}}))
}
