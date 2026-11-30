package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

type folderBackend interface {
	WithEvidenceFolder(path string) (Backend, string, error)
}

func needsFolder(task string) bool {
	switch task {
	case TaskHostAIConfig, TaskMonitor, TaskHostRules, TaskRuleDraft, TaskHostSIEM, TaskHostReview, TaskHunt, TaskSavedHunts, TaskHashPivot, TaskStored, TaskResponse, TaskContainment, TaskCoverage, TaskKEV, TaskPatch:
		return false
	default:
		return true
	}
}

func (m Model) openFolderEntry(next menuItem, resume bool) Model {
	if _, ok := m.backend.(folderBackend); !ok {
		m.notice = "Choose an evidence folder when starting Omamori: omamori ui <folder>"
		return m
	}
	m.folderInput = []rune(m.target)
	m.folderNext, m.folderContinue = next, resume
	m.setupError, m.notice = "", ""
	m.step = stepEvidenceFolder
	return m
}

func (m Model) folderKey(msg tea.KeyMsg) (Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.step, m.setupError, m.folderInput = stepMenu, "", nil
	case tea.KeyEnter:
		path := strings.TrimSpace(string(m.folderInput))
		if path == "" {
			m.setupError = "Enter the path of an existing folder."
			return m, nil
		}
		backend, resolved, err := m.backend.(folderBackend).WithEvidenceFolder(path)
		if err != nil {
			m.setupError = err.Error()
			return m, nil
		}
		m.backend, m.target, m.step = backend, resolved, stepMenu
		m.setupError, m.folderInput = "", nil
		if m.folderContinue {
			m.folderContinue = false
			return m.openMenuItem(m.folderNext)
		}
		m.notice = "Evidence folder: " + resolved
	case tea.KeyCtrlU:
		m.folderInput = nil
		m.setupError = ""
	case tea.KeyBackspace:
		m.folderInput = m.folderInput[:max(0, len(m.folderInput)-1)]
		m.setupError = ""
	case tea.KeyRunes, tea.KeySpace:
		value := msg.Runes
		if msg.Type == tea.KeySpace {
			value = []rune{' '}
		}
		typed := []rune(cleanInput(string(value)))
		m.folderInput = append(m.folderInput, typed[:min(len(typed), max(0, pathLimit-len(m.folderInput)))]...)
		m.setupError = ""
	}
	return m, nil
}

func (m Model) folderView() string {
	lines := []string{m.oneLineHeader(), "", m.accentLine("Choose evidence folder"), ""}
	if m.folderContinue {
		lines = append(lines, m.dimLine("For "+m.folderNext.label), "")
	}
	line := m.editingLine(string(m.folderInput))
	if len(m.folderInput) == 0 {
		line = m.truncate(selectMarker+"_ Type folder path here", 0)
	}
	lines = append(lines, m.bodyLine("Folder path"), styleSelected.Render(line))
	if m.setupError != "" {
		lines = append(lines, m.warnLine(m.setupError))
	}
	return m.plainPage(lines, m.actionFooter([]hint{{"enter", "use folder"}, {"esc", "back"}, {"ctrl+u", "clear"}}, []hint{{"↵", "use folder"}, {"esc", "back"}}))
}
