package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-runewidth"
)

func TestReportReaderPaginatesResizesAndReturnsToScrollback(t *testing.T) {
	m, cmd := startedRun(t, finishedRunner(strings.Repeat("a field that wraps 日本語\n", 10)+"LAST", true))
	m = sized(settle(m, cmd), 23, 7)
	if m.lastResult == nil {
		t.Fatal("missing last result")
	}
	m, cmd = press(t, m, "r")
	if effects := effectsOf(cmd); m.screen != reportScreen || len(effects) != 1 || effects[0] != "enter-alt" {
		t.Fatalf("open reader: %v", effects)
	}
	if strings.Contains(m.View(), "LAST") {
		t.Fatal("whole report leaked outside first page")
	}
	for _, line := range strings.Split(m.View(), "\n") {
		if runewidth.StringWidth(styleCodes.ReplaceAllString(line, "")) > 23 {
			t.Fatalf("wide line: %s", line)
		}
	}
	m = pressType(t, m, tea.KeyEnd)
	if !strings.Contains(m.View(), "LAST") {
		t.Fatal("last line missing")
	}
	m = sized(m, 80, 12)
	if m.reportOffset > m.reportEnd() || !strings.Contains(m.View(), "LAST") {
		t.Fatal("resize moved past the report")
	}
	m, cmd = press(t, m, "esc")
	if effects := effectsOf(cmd); m.screen != runScreen || len(effects) != 1 || effects[0] != "exit-alt" || !strings.Contains(m.Printed(), "LAST") {
		t.Fatalf("scrollback was lost: %v", effects)
	}
	m, _ = press(t, m, "r")
	m, _ = press(t, m, "enter")
	if m.screen != homeScreen || m.step != stepMenu {
		t.Fatal("menu shortcut failed")
	}
}

func TestCompactActionFootersKeepCompletePrimaryKeys(t *testing.T) {
	for _, width := range []int{30, 46, 60, 80} {
		m := sized(newModel("/work", nil), width, 16)
		m.step = stepConsent
		for _, tc := range []struct {
			plan Plan
			key  string
		}{
			{Plan{Summary: "Save a hunt", Preview: "Save a hunt", Local: true}, "start"},
			{Plan{Summary: "summary", Preview: "request"}, "send"},
			{Plan{Summary: "device", ConfirmAction: "isolate device"}, "ctrl+y"},
		} {
			m.plan = &tc.plan
			line := styleCodes.ReplaceAllString(lastLine(m.View()), "")
			if !strings.Contains(line, tc.key) || !strings.Contains(line, "esc: cancel") || strings.Contains(line, "…") || runewidth.StringWidth(line) > width {
				t.Fatalf("%d-column confirmation: %q", width, line)
			}
		}
		m.screen = runScreen
		line := styleCodes.ReplaceAllString(lastLine(m.View()), "")
		if !strings.Contains(line, "r:") || !strings.Contains(line, "menu") || strings.Contains(line, "…") {
			t.Fatalf("%d-column results: %q", width, line)
		}
		m.screen = reportScreen
		line = styleCodes.ReplaceAllString(lastLine(m.View()), "")
		if !strings.Contains(line, "esc: back") || !strings.Contains(line, "menu") || strings.Contains(line, "…") {
			t.Fatalf("%d-column reader: %q", width, line)
		}
	}
}
