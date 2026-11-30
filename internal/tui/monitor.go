package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// MonitorSnapshot is an operator-facing view of the current host. The backend
// reads persisted status and a bounded page of findings without contacting a model.
type MonitorSnapshot struct {
	State, Detail, Provider, Model string
	Pending, Unread                int64
	Findings                       []MonitorFinding
	More                           bool
}
type MonitorFinding struct {
	Delivery, RunID                                      string
	ID, Severity, Title, Reason, Origin, Provider, Model string
	Created                                              time.Time
	Evidence                                             []MonitorEvidence
	Acknowledged                                         bool
}
type MonitorEvidence struct{ ID, Ref, Source, Summary string }
type monitorBackend interface {
	HostMonitor(context.Context, int) (MonitorSnapshot, error)
	AcknowledgeHostFinding(context.Context, string) error
}

const TaskHostAIConfig = "host-ai-config"
const TaskMonitor = "ai-monitor"
const monitorInterval = 5 * time.Second

type monitorRequest struct{}
type monitorTick struct{ generation int }
type monitorData struct {
	seq, page int
	snapshot  MonitorSnapshot
	err       error
}
type monitorAck struct {
	id  string
	err error
}

type monitorViewState struct {
	statusOpen                            bool
	caseLink                              bool
	snapshot                              MonitorSnapshot
	page, cursor, scroll, seq, generation int
	loaded                                bool
	ackID, problem, feedback              string
	ackCancel, readCancel                 context.CancelFunc
	detail                                *MonitorFinding
}

func (m Model) monitorVisible() bool {
	return m.atWorkspace() || (!m.quitting && m.screen == homeScreen && m.step == stepMonitor)
}
func (m *Model) stopMonitorRead() {
	if m.monitor.readCancel != nil {
		m.monitor.readCancel()
		m.monitor.readCancel = nil
	}
	m.monitor.generation++
}
func (m *Model) readMonitor() tea.Cmd {
	backend, ok := m.backend.(monitorBackend)
	if !ok || !m.monitorVisible() {
		return nil
	}
	m.stopMonitorRead()
	page := 0 // The workspace only needs status and unread counts.
	if m.step == stepMonitor {
		page = max(1, m.monitor.page)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	m.monitor.readCancel = cancel
	m.monitor.seq++
	seq := m.monitor.seq
	return func() tea.Msg {
		defer cancel()
		s, err := backend.HostMonitor(ctx, page)
		return monitorData{seq, page, s, err}
	}
}

func (m Model) receiveMonitor(msg monitorData) (tea.Model, tea.Cmd) {
	if m.quitting || msg.seq != m.monitor.seq || m.monitor.readCancel == nil {
		return m, nil
	}
	m.monitor.readCancel = nil
	if msg.err != nil {
		m.monitor.problem = "AI monitor status unavailable. Press r in the inbox to retry."
	} else {
		id := ""
		if m.monitor.page == msg.page && m.monitor.cursor < len(m.monitor.snapshot.Findings) {
			id = m.monitor.snapshot.Findings[m.monitor.cursor].ID
		}
		m.monitor.snapshot, m.monitor.loaded, m.monitor.problem = msg.snapshot, true, ""
		m.monitor.page = msg.page
		m.monitor.cursor = min(m.monitor.cursor, max(len(msg.snapshot.Findings)-1, 0))
		for i, f := range msg.snapshot.Findings {
			if f.ID == id {
				m.monitor.cursor = i
			}
			if m.monitor.detail != nil && f.ID == m.monitor.detail.ID {
				m.monitor.detail = &f
			}
		}
	}
	if !m.monitorVisible() {
		return m, nil
	}
	g := m.monitor.generation
	return m, tea.Tick(monitorInterval, func(time.Time) tea.Msg { return monitorTick{g} })
}

func (m Model) openMonitor() (Model, tea.Cmd) {
	if _, ok := m.backend.(monitorBackend); !ok {
		m.notice = "AI monitor is unavailable in this session."
		return m, nil
	}
	m.step, m.notice = stepMonitor, ""
	m.monitor.page, m.monitor.cursor, m.monitor.scroll = 1, 0, 0
	m.monitor.detail, m.monitor.feedback = nil, ""
	m.monitor.statusOpen = false
	// A cached snapshot of a different page should never appear as page one.
	m.monitor.snapshot.Findings = nil
	m.monitor.snapshot.More = false
	cmd := m.readMonitor()
	return m, cmd
}

func (m Model) monitorKey(key string) (Model, tea.Cmd) {
	v := &m.monitor
	if key == "esc" && v.statusOpen {
		v.statusOpen = false
		v.scroll = 0
		return m, nil
	}
	if key == "esc" || key == "left" && v.detail != nil {
		if v.detail != nil {
			v.detail, v.scroll = nil, 0
			return m, nil
		}
		m.step = stepMenu
		return m, nil
	}
	if key == "r" {
		cmd := m.readMonitor()
		return m, cmd
	}
	if v.statusOpen {
		switch key {
		case "up":
			v.scroll--
		case "down":
			v.scroll++
		case "pgup":
			v.scroll -= m.monitorRoom()
		case "pgdown":
			v.scroll += m.monitorRoom()
		case "home":
			v.scroll = 0
		case "end":
			v.scroll = len(m.monitorStatusLines())
		case "c":
			return m.editAIWatch(), nil
		}
		v.scroll = min(max(v.scroll, 0), max(0, len(m.monitorStatusLines())-m.monitorRoom()))
		return m, nil
	}
	if v.detail != nil {
		switch key {
		case "up":
			v.scroll = max(0, v.scroll-1)
		case "down":
			v.scroll++
		case "pgup":
			v.scroll = max(0, v.scroll-m.monitorRoom())
		case "pgdown":
			v.scroll += m.monitorRoom()
		case "home":
			v.scroll = 0
		case "end":
			v.scroll = len(m.findingLines(*v.detail))
		case "l":
			if v.detail.RunID != "" && v.detail.ID != "" {
				m = m.openForm(TaskResponse)
				if m.step != stepForm {
					return m, nil
				}
				m.setField("caseAction", "attach")
				m.setField("caseID", "")
				m.setField("caseRun", v.detail.RunID)
				m.setField("caseAlert", v.detail.ID)
				m.formCursor = 1
				m.monitor.caseLink = true
			}
			return m, nil
		case "a":
			if !v.detail.Acknowledged && v.ackID == "" {
				id := v.detail.ID
				ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
				v.ackCancel, v.ackID, v.feedback = cancel, id, ""
				backend := m.backend.(monitorBackend)
				return m, func() tea.Msg { defer cancel(); return monitorAck{id, backend.AcknowledgeHostFinding(ctx, id)} }
			}
		}
		v.scroll = min(v.scroll, max(0, len(m.findingLines(*v.detail))-m.monitorRoom()))
		return m, nil
	}
	switch key {
	case "up":
		v.cursor = moveUp(v.cursor, len(v.snapshot.Findings))
	case "down":
		v.cursor = moveDown(v.cursor, len(v.snapshot.Findings))
	case "enter":
		if v.cursor < len(v.snapshot.Findings) {
			f := v.snapshot.Findings[v.cursor]
			v.detail = &f
			v.scroll = 0
			v.feedback = ""
		}
	case "right", "left":
		if key == "right" && !v.snapshot.More || key == "left" && v.page <= 1 {
			return m, nil
		}
		if key == "right" {
			v.page++
		} else {
			v.page--
		}
		v.cursor = 0
		v.snapshot.Findings = nil
		v.snapshot.More = false
		cmd := m.readMonitor()
		return m, cmd
	case "i":
		v.statusOpen = true
		v.scroll = 0
	case "c":
		return m.editAIWatch(), nil
	}
	return m, nil
}

func (m Model) receiveMonitorAck(msg monitorAck) (tea.Model, tea.Cmd) {
	if m.quitting || msg.id != m.monitor.ackID {
		return m, nil
	}
	m.monitor.ackID, m.monitor.ackCancel = "", nil
	// The operator may have opened a different finding while the write was
	// underway. Never attach the previous receipt to the newly selected row.
	selected := m.monitor.detail != nil && m.monitor.detail.ID == msg.id
	if msg.err != nil {
		if selected {
			m.monitor.feedback = "Acknowledgement failed. Press a to retry."
		}
		return m, nil
	}
	if selected {
		m.monitor.feedback = "Acknowledged"
		updated := *m.monitor.detail
		updated.Acknowledged = true
		m.monitor.detail = &updated
	}
	cmd := m.readMonitor()
	return m, cmd
}

func oneLine(text string) string { return strings.ReplaceAll(safeText(text), "\n", " ") }
func (m Model) monitorLabel() string {
	s := m.monitor.snapshot
	if m.monitor.problem != "" {
		return "AI monitor · status unavailable"
	}
	if !m.monitor.loaded {
		return "AI monitor · reading status"
	}
	state := strings.TrimSpace(strings.ReplaceAll(oneLine(s.State), "_", " "))
	if state == "" {
		state = "status unavailable"
	}
	return fmt.Sprintf("AI · %d new · %s", s.Unread, state)
}
func (m Model) monitorStatusLine(prefix string) string {
	text := m.truncate(prefix+m.monitorLabel(), 0)
	if m.monitor.problem != "" {
		return styleBad.Render(text)
	}
	switch strings.ToLower(strings.ReplaceAll(m.monitor.snapshot.State, "_", " ")) {
	case "monitoring", "working", "ready", "reviewing":
		return styleGood.Render(text)
	case "paused", "rate limited", "daily token limit", "limited coverage", "native intake paused", "intake heartbeat overdue", "waiting for local model", "waiting for model", "provider unavailable", "response rejected", "needs setup", "configuration pending", "storage error", "upgrade collector", "stale heartbeat":
		return styleWarn.Render(text)
	default:
		return styleAccent.Render(text)
	}
}

func (m Model) monitorRoom() int {
	if m.height <= 0 {
		return 16
	}
	return max(1, m.height-5)
}
func severityStyle(level string) lipgloss.Style {
	switch strings.ToLower(level) {
	case "critical", "high":
		return styleBad
	case "medium":
		return styleWarn
	}
	return styleBody
}

func (m Model) monitorView() string {
	v := m.monitor
	if v.statusOpen {
		lines := []string{m.oneLineHeader(), m.accentLine("AI monitor / Status")}
		body := m.monitorStatusLines()
		offset := min(v.scroll, max(0, len(body)-m.monitorRoom()))
		end := min(offset+m.monitorRoom(), len(body))
		lines = append(lines, body[offset:end]...)
		keys := []hint{{"esc", "inbox"}, {"c", "configure"}, {"↑↓", "scroll"}, {"r", "refresh"}}
		return m.plainPage(lines, m.actionFooter(keys, keys))
	}
	if v.detail != nil {
		f := *v.detail
		lines := []string{m.oneLineHeader(), m.accentLine("AI monitor / Finding")}
		body := m.findingLines(f)
		first := min(v.scroll, max(0, len(body)-m.monitorRoom()))
		lines = append(lines, body[first:min(len(body), first+m.monitorRoom())]...)
		status := v.feedback
		if v.ackID == f.ID {
			status = "Saving acknowledgement…"
		} else if f.Acknowledged {
			status = "Acknowledged"
		}
		lines = append(lines, m.dimLine(status))
		keys := []hint{{"esc", "inbox"}, {"↑↓", "scroll"}}
		if f.RunID != "" {
			keys = []hint{{"esc", "inbox"}, {"l", "link case"}, {"↑↓", "scroll"}}
		}
		if !f.Acknowledged && v.ackID == "" {
			keys = append([]hint{{"a", "acknowledge"}}, keys...)
		}
		return m.plainPage(lines, m.actionFooter(keys, keys))
	}
	s := v.snapshot
	lines := []string{m.oneLineHeader(), m.accentLine("AI monitor / Findings"), m.monitorStatusLine("")}
	if s.Detail != "" {
		first, _, _ := strings.Cut(s.Detail, "\n")
		lines = append(lines, m.dimLine(oneLine(first)))
	}
	if s.Provider != "" || s.Model != "" {
		lines = append(lines, m.dimLine(strings.TrimSpace(oneLine(s.Provider)+" "+oneLine(s.Model))))
	}
	if s.Pending > 0 {
		lines = append(lines, m.dimLine(fmt.Sprintf("%d pending", s.Pending)))
	}
	if v.problem != "" {
		lines = append(lines, m.warnLine(v.problem))
	}
	rows := s.Findings
	if len(rows) == 0 {
		message := "No findings on this page."
		if v.readCancel != nil {
			message = "Reading findings…"
		} else if v.problem != "" {
			message = "Findings could not be refreshed."
		}
		lines = append(lines, "", m.dimLine(message))
	} else {
		room := len(rows)
		if m.height > 0 {
			room = max(1, m.height-len(lines)-4)
		}
		first, last := visibleRange(v.cursor, len(rows), room)
		lines = append(lines, "")
		for i := first; i < last; i++ {
			f := rows[i]
			mark := idleMarker
			if i == v.cursor {
				mark = selectMarker
			}
			status := "•"
			if f.Acknowledged {
				status = " "
			}
			origin := oneLine(f.Origin)
			switch strings.ToLower(origin) {
			case "ai hypothesis":
				origin = "AI"
			case "rule match":
				origin = "rule"
			}
			label := fmt.Sprintf("%s%s [%s] %s · %s", mark, status, oneLine(f.Severity), origin, oneLine(f.Title))
			style := severityStyle(f.Severity)
			if i == v.cursor {
				style = style.Bold(true)
			}
			lines = append(lines, style.Render(m.truncate(label, 0)))
		}
	}
	if v.page > 1 || s.More {
		lines = append(lines, m.dimLine(fmt.Sprintf("Page %d · ←/→ page", v.page)))
	}
	wide := []hint{{"enter", "finding"}, {"esc", "back"}, {"i", "status"}, {"c", "configure"}, {"↑↓", "move"}, {"r", "refresh"}}
	compact := []hint{{"↵", "read"}, {"esc", "back"}, {"i", "status"}, {"c", "setup"}, {"r", "refresh"}}
	if len(rows) == 0 {
		wide = []hint{{"c", "configure"}, {"esc", "back"}, {"i", "status"}, {"r", "refresh"}}
		compact = []hint{{"c", "setup"}, {"esc", "back"}, {"i", "status"}, {"r", "refresh"}}
	}
	return m.plainPage(lines, m.actionFooter(wide, compact))
}

func (m Model) monitorStatusLines() []string {
	s := m.monitor.snapshot
	parts := []string{m.monitorLabel(), strings.TrimSpace(oneLine(s.Provider) + " " + oneLine(s.Model)), fmt.Sprintf("%d pending records", s.Pending)}
	parts = append(parts, strings.Split(s.Detail, "\n")...)
	if m.monitor.problem != "" {
		parts = append(parts, m.monitor.problem)
	}
	var out []string
	for _, part := range parts {
		if strings.TrimSpace(part) == "" {
			continue
		}
		for _, line := range wrapLine(oneLine(part), m.width) {
			out = append(out, m.bodyLine(line))
		}
	}
	return out
}

func (m Model) findingLines(f MonitorFinding) []string {
	var lines []string
	width := m.width
	if width <= 0 {
		width = 80
	}
	add := func(s string) {
		for _, v := range wrapLine(oneLine(s), width) {
			lines = append(lines, m.bodyLine(v))
		}
	}
	add(fmt.Sprintf("[%s] %s", f.Severity, f.Title))
	origin := f.Origin
	if !f.Created.IsZero() {
		origin += " · " + f.Created.UTC().Format(time.RFC3339)
	}
	add(origin)
	if f.Delivery != "" {
		add("Notification · " + f.Delivery)
	}
	if f.Provider != "" || f.Model != "" {
		add(strings.TrimSpace(f.Provider + " " + f.Model))
	}
	lines = append(lines, m.accentLine("Reason"))
	add(f.Reason)
	lines = append(lines, "", m.accentLine("Evidence"))
	for _, e := range f.Evidence {
		add(strings.TrimSpace(e.Source + " " + e.Ref))
		if e.Summary != "" {
			add(e.Summary)
		}
		if e.ID != "" {
			add("Event " + e.ID)
		}
	}
	if len(f.Evidence) == 0 {
		add("No linked evidence available.")
	}
	if f.RunID != "" {
		add("Run " + f.RunID)
	}
	add("Finding " + f.ID)
	return lines
}
