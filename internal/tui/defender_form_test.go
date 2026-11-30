package tui

import (
	tea "github.com/charmbracelet/bubbletea"
	"strings"
	"testing"
)

func TestDeviceActionNeedsTheDisplayedConfirmationKey(t *testing.T) {
	confirmed := 0
	m := newModel("/work", nil)
	m.step = stepConsent
	m.plan = &Plan{Title: "Defender containment", ConfirmAction: "isolate device", Summary: "Device: m123\nReason: test", Confirm: func() { confirmed++ }, Run: finishedRunner("ok", true)}
	if !strings.Contains(m.View(), "ctrl+y: isolate device") || !strings.Contains(m.View(), "Device: m123") {
		t.Fatal(m.View())
	}
	m, _ = pressAll(t, m, "enter", "y")
	if confirmed != 0 || m.step != stepConsent {
		t.Fatal("plain enter submitted a device action")
	}
	m = pressType(t, m, tea.KeyCtrlY)
	if confirmed != 1 || !m.running {
		t.Fatal("explicit confirmation was ignored")
	}
	m.stopWork()
}
