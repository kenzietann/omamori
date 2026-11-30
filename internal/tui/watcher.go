package tui

import (
	"context"
	"errors"
	"path/filepath"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

const TaskWatch = "sensor-watch"

var watchFields = []formField{
	{key: "sensorFormat", label: "Sensor format", choices: []choice{{"suricata", "Suricata EVE JSONL"}, {"wazuh", "Wazuh alerts JSONL"}}},
	{key: "sensorName", label: "Sensor name (empty uses this hostname)", limit: 100},
	{key: "sensorFile", label: "File relative to the target folder", limit: pathLimit, required: "Enter the sensor file, such as eve.json."},
}

type watchJob struct {
	ctx     context.Context
	cancel  context.CancelFunc
	updates chan string
}
type watchProgress struct {
	job  *watchJob
	text string
}
type watchEnded struct {
	job    *watchJob
	result Result
	err    error
}

func watchUpdates(job *watchJob) tea.Cmd {
	return func() tea.Msg {
		select {
		case text := <-job.updates:
			return watchProgress{job, text}
		case <-job.ctx.Done():
			return nil
		}
	}
}

func (m Model) startWatcher(plan *Plan) (tea.Model, tea.Cmd) {
	if m.watch != nil {
		return m, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &watchJob{ctx: ctx, cancel: cancel, updates: make(chan string, 1)}
	m.watch = job
	m.watchSource = filepath.Join(m.target, m.formValue("sensorFile"))
	m.watchState = "Starting"
	m.watchText = ""
	m.step = stepWatch
	m.plan = nil
	m.notice = ""
	plan.Confirm()
	run := func() tea.Msg {
		res, err := plan.Run(ctx, func(text string) {
			// Status is a snapshot. Keep the latest, even while another screen is open.
			select {
			case <-job.updates:
			default:
			}
			select {
			case job.updates <- text:
			case <-ctx.Done():
			}
		})
		return watchEnded{job, res, err}
	}
	return m, tea.Batch(run, watchUpdates(job))
}

func (m Model) endWatcher(msg watchEnded) Model {
	if m.watch != msg.job {
		return m
	}
	m.watch.cancel()
	m.watch = nil
	m.watchState = "Stopped"
	if msg.result.Report != "" {
		m.watchText = msg.result.Report
	}
	if msg.err != nil && !errors.Is(msg.err, context.Canceled) {
		m.watchState = "Failed"
		m.watchText = msg.err.Error() + "\n" + m.watchText
	}
	return m
}

func (m Model) watchKeys(key string) (Model, tea.Cmd) {
	switch key {
	case "esc", "enter":
		m.step = stepMenu
	case "s":
		if m.watch != nil {
			m.watchState = "Stopping"
			m.watch.cancel()
		}
	case "r":
		if m.watch == nil {
			return m.openForm(TaskWatch), nil
		}
	}
	return m, nil
}

func (m Model) watchView() string {
	lines := []string{m.oneLineHeader(), "", m.accentLine("Sensor watch · " + m.watchState), m.dimLine(m.watchSource), ""}
	for _, line := range strings.Split(safeText(m.watchText), "\n") {
		for _, part := range wrapLine(line, m.width) {
			lines = append(lines, m.bodyLine(part))
		}
	}
	hints := []hint{{"esc", "menu"}}
	if m.watch != nil {
		hints = append(hints, hint{"s", "stop watcher"})
	} else {
		hints = append(hints, hint{"r", "resume or choose source"})
	}
	return m.plainPage(lines, m.footer(hints...))
}
