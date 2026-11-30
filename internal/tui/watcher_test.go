package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

func TestWatchRunsWhileHuntFormIsOpen(t *testing.T) {
	b := &fakeBackend{choices: []Choice{localChoice}}
	m := New("/evidence", b, Defaults{}).openForm(TaskWatch)
	m.setField("sensorFile", "eve.json")
	m, _ = press(t, m, "enter")
	if len(b.setups) != 1 || b.setups[0].Options.SensorFile != "eve.json" || b.setups[0].Options.SensorFormat != "suricata" {
		t.Fatalf("sensor form: %+v", b.setups)
	}
	waiting := make(chan struct{})
	m.plan.Run = func(ctx context.Context, step func(string)) (Result, error) {
		step("Watching 2 events")
		close(waiting)
		<-ctx.Done()
		return Result{Report: "2 events"}, ctx.Err()
	}
	m, cmd := press(t, m, "enter")
	batch := batchOf(t, cmd)
	if m.step != stepWatch || m.watch == nil || m.running {
		t.Fatal("watcher started as foreground task")
	}
	finished := make(chan tea.Msg, 1)
	go func() { finished <- batch[0]() }()
	<-waiting
	updated, _ := m.Update(batch[1]())
	m = updated.(Model)
	if !strings.Contains(m.View(), "Watching 2 events") {
		t.Fatal(m.View())
	}
	m, _ = press(t, m, "esc")
	m = m.openForm(TaskHunt)
	if m.step != stepForm || m.watch == nil || !strings.Contains(m.View(), "Hunt stored evidence") {
		t.Fatal("cannot hunt while watching")
	}
	m.step = stepWatch
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("s")})
	m = updated.(Model)
	select {
	case done := <-finished:
		updated, _ = m.Update(done)
		m = updated.(Model)
	case <-time.After(time.Second):
		t.Fatal("watcher did not stop")
	}
	if m.watch != nil || m.watchState != "Stopped" || !strings.Contains(m.View(), "2 events") {
		t.Fatalf("stop: %s", m.View())
	}
	m, _ = m.watchKeys("r")
	if m.step != stepForm || m.formValue("sensorFile") != "eve.json" {
		t.Fatal("resume lost the source")
	}
}
