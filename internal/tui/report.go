package tui

import (
	"fmt"
	"strings"
)

// The original output stays in terminal scrollback. The reader gives keyboard-only
// terminals a full-screen, width-aware view of the most recent result.
func (m *Model) reflowReport() {
	if m.lastResult == nil {
		return
	}
	m.reportLines = nil
	for _, line := range strings.Split(resultBody(*m.lastResult), "\n") {
		style := styleReportLine(line)
		for _, piece := range wrapLine(line, m.width) {
			m.reportLines = append(m.reportLines, style.Render(m.truncate(piece, 0)))
		}
	}
	m.reportOffset = min(m.reportOffset, m.reportEnd())
}

func (m Model) reportRoom() int { return max(1, m.height-2) }
func (m Model) reportEnd() int  { return max(0, len(m.reportLines)-m.reportRoom()) }

func (m Model) handleReportKey(key string) Model {
	switch key {
	case "up", "k":
		m.reportOffset--
	case "down", "j":
		m.reportOffset++
	case "pgup":
		m.reportOffset -= m.reportRoom()
	case "pgdown", " ":
		m.reportOffset += m.reportRoom()
	case "home":
		m.reportOffset = 0
	case "end":
		m.reportOffset = m.reportEnd()
	case "esc", "r":
		m.screen, m.leaveFullScreen = runScreen, true
	case "enter", "b":
		m.screen, m.step, m.notice = homeScreen, stepMenu, ""
	}
	m.reportOffset = min(max(0, m.reportOffset), m.reportEnd())
	return m
}

func (m Model) reportView() string {
	end := min(m.reportOffset+m.reportRoom(), len(m.reportLines))
	lines := []string{m.accentLine(fmt.Sprintf("%s · lines %d–%d of %d", m.titleText(), m.reportOffset+1, end, len(m.reportLines)))}
	lines = append(lines, m.reportLines[m.reportOffset:end]...)
	lines = append(lines, m.actionFooter([]hint{{"enter", "menu"}, {"esc", "back"}, {"↑/↓", "scroll"}, {"pgup/pgdn", "page"}}, []hint{{"esc", "back"}, {"↵", "menu"}, {"↑↓", "scroll"}, {"Pg", "page"}}))
	return strings.Join(lines, "\n")
}
