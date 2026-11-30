package tui

import (
	"errors"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-runewidth"
	"github.com/muesli/termenv"
)

func TestFilteredMenuOpensTheMatchingWorkflow(t *testing.T) {
	withProfile(t, termenv.Ascii)
	start := sized(newModel("/evidence", nil), 56, 18)
	for query, task := range map[string]string{
		"pcap zeek": TaskDetect, "patch cve": TaskPatch, "ClAmAV": TaskToolReview, "pslist": TaskToolReview,
		"navigator": TaskCoverage, "containment": TaskContainment, "threat hunting": TaskHunt, "CISA": TaskKEV,
	} {
		m := typeText(t, start, "/"+query)
		if got := m.menuMatches(); len(got) == 0 || got[0].task != task || !strings.Contains(m.View(), got[0].label) {
			t.Fatalf("%s: matches %+v, view %q", query, got, m.View())
		}
		next, _ := press(t, m, "enter")
		if next.task != task || next.step != stepForm {
			t.Fatalf("%s selected %s, step %d", query, next.task, next.step)
		}
	}
	m, _ := press(t, start, "down")
	m = typeText(t, m, "/qno-match")
	m, _ = press(t, m, "enter")
	if !strings.Contains(m.View(), "No matching actions") || m.quitting || m.step != stepMenu {
		t.Fatalf("empty results: %q", m.View())
	}
	back, _ := press(t, m, "esc")
	if back.cursor != 1 || back.menuFiltering || back.menuQuery != "" {
		t.Fatalf("escape lost the original position: %+v", back)
	}
}

func TestResponseFormValidatesOnlyTheChosenAction(t *testing.T) {
	b := &fakeBackend{runner: finishedRunner("ok", true)}
	m := openForm(t, b, Defaults{}, TaskResponse)
	m = pressType(t, pressType(t, m, tea.KeyRight), tea.KeyRight)
	m, _ = press(t, m, "enter")
	if m.formFields()[m.formCursor].key != "caseTitle" || m.setupError == "" {
		t.Fatalf("missing title: %+v", m)
	}
	m = typeText(t, m, "Production")
	m, _ = press(t, m, "up")
	m = pressType(t, pressType(t, m, tea.KeyLeft), tea.KeyLeft)
	if len(m.formFields()) != 3 || slices.ContainsFunc(m.formFields(), func(f formField) bool { return f.key == "caseTitle" }) {
		t.Fatalf("irrelevant fields: %+v", m.formFields())
	}
	next, _ := press(t, m, "enter")
	if next.step != stepConsent || len(b.setups) != 1 || b.setups[0].Options.Case != (CaseOptions{Action: "list"}) {
		t.Fatalf("setup includes invisible data: %+v", b.setups)
	}
	m.rememberCase(Result{CaseID: "c_new", CaseVersion: 4})
	if got := m.caseOptions(); got != (CaseOptions{Action: "open", ID: "c_new"}) || m.formValues["caseVersion"] != "4" {
		t.Fatalf("case was not kept available: %+v, %+v", got, m.formValues)
	}
}

func TestWorkspacesCollectAllTasksAndKeepLocation(t *testing.T) {
	withProfile(t, termenv.Ascii)
	m := sized(newModel("/evidence", nil), 46, 16)
	if items := m.menuMatches(); len(items) != 7 || items[0].task != TaskHostSIEM || strings.Contains(m.View(), "Exposure check") {
		t.Fatalf("home: %s", m.View())
	}
	for groupIndex, row := range workspaces {
		if row.kind != menuGroup {
			continue
		}
		m.cursor = groupIndex
		m, _ = press(t, m, "enter")
		group := m.menuMatches()
		if len(group) == 0 || !slices.IsSortedFunc(group, func(a, b menuItem) int { return strings.Compare(strings.ToLower(a.label), strings.ToLower(b.label)) }) {
			t.Fatalf("%s: %+v", row.label, group)
		}
		for _, item := range group {
			if item.modeOnly || item.group != row.group {
				t.Fatalf("wrong workspace action: %+v", item)
			}
		}
		find := typeText(t, m, "/CISA")
		if find.menuMatches()[0].task != TaskKEV {
			t.Fatal("global search is confined to a workspace")
		}
		find, _ = press(t, find, "esc")
		if find.group != row.group || find.cursor != m.cursor {
			t.Fatal("search lost workspace selection")
		}
		m, _ = press(t, m, "esc")
		if m.group != "" || m.cursor != groupIndex {
			t.Fatal("back lost the workspace")
		}
	}
}

func TestCombinedModesSwitchTheUnderlyingTaskAndSubmitOnlyItsFields(t *testing.T) {
	b := &fakeBackend{choices: []Choice{localChoice}}
	for _, pair := range [][2]string{{TaskDetect, TaskAnalyze}, {TaskForensics, TaskForensicsAnalyze}, {TaskHunt, TaskSavedHunts}, {TaskHostSIEM, TaskHostReview}} {
		m := New("", b, Defaults{})
		if needsFolder(pair[0]) {
			m.target = "/evidence"
		}
		m = m.openForm(pair[0])
		before := m.task
		for i := 0; i < 9 && m.task == before; i++ {
			m = pressType(t, m, tea.KeyRight)
		}
		if m.task != pair[1] || m.formCursor != 0 {
			t.Fatalf("%s -> %s", before, m.task)
		}
		if pair[1] == TaskHostReview {
			if got := m.formOptions(); got.HostAction != "review" || got.HostScope != "" {
				t.Fatalf("host options %+v", got)
			}
		} else if pair[1] == TaskSavedHunts {
			m, _ = press(t, m, "enter")
			last := b.setups[len(b.setups)-1]
			if last.Task != TaskSavedHunts || last.Options.SavedMode != "list" || last.Options.HuntKind != "" {
				t.Fatalf("wrong saved operation: %+v", last)
			}
		} else if m.formValue("knownGood") != "" || !slices.ContainsFunc(m.formFields(), func(f formField) bool { return f.key == "recording" }) {
			t.Fatalf("AI mode fields: %+v", m.formFields())
		}
	}
}

type switchableFolder struct{ *fakeBackend }

func (b switchableFolder) WithEvidenceFolder(text string) (Backend, string, error) {
	if text != "logs" {
		return nil, "", errors.New("unknown folder")
	}
	return b, "/data/logs", nil
}

func TestFolderChooserResumesWorkflowAndEscPreservesSearch(t *testing.T) {
	b := switchableFolder{&fakeBackend{}}
	m := typeText(t, New("", b, Defaults{}), "/review tool exports")
	m, _ = press(t, m, "enter")
	if m.step != stepEvidenceFolder {
		t.Fatal(m.View())
	}
	m = typeText(t, m, "bad")
	m, _ = press(t, m, "enter")
	if m.step != stepEvidenceFolder || m.target != "" {
		t.Fatal("invalid folder accepted")
	}
	m, _ = press(t, m, "esc")
	if !m.menuFiltering || m.step != stepMenu {
		t.Fatal("escape lost search")
	}
	m, _ = press(t, m, "enter")
	m = typeText(t, m, "logs")
	m, _ = press(t, m, "enter")
	if m.step != stepForm || m.task != TaskToolReview || m.target != "/data/logs" {
		t.Fatalf("lost workflow: %q %d %s", m.task, m.step, m.target)
	}
}

func TestHostActionsHaveOnlyApplicableSettingsAndRetentionReopensInStatus(t *testing.T) {
	b := &fakeBackend{}
	m := New("", b, Defaults{}).openForm(TaskHostSIEM)
	if o := m.formOptions(); o.HostAction != "status" || o.HostScope != "auto" {
		t.Fatal(o)
	}
	m = choose(t, m, "hostAction", "retention")
	m = choose(t, m, "hostRetentionMode", "manual")
	m = choose(t, m, "hostRetentionApply", "apply")
	if o := m.formOptions(); !o.HostRetentionApply || o.HostScope != "" {
		t.Fatal(o)
	}
	m = m.openForm(TaskHostSIEM)
	m = choose(t, m, "hostAction", "retention")
	if o := m.formOptions(); o.HostRetentionMode != "status" || o.HostRetentionApply {
		t.Fatal("previous prune selection persisted")
	}
	m = m.openForm(TaskHostRules)
	m = choose(t, m, "hostRuleAction", "enable")
	m = fill(t, m, "hostRuleFile", "rules.yml")
	if o := m.formOptions(); o.HostRuleFile != "rules.yml" || o.HostRuleName != "" {
		t.Fatal(o)
	}
	m = choose(t, m, "hostRuleAction", "disable")
	if o := m.formOptions(); o.HostRuleFile != "" || o.HostRuleAction != "disable" {
		t.Fatal(o)
	}
	m = m.openForm(TaskRuleDraft)
	if o := m.formOptions(); !o.NativeRule || o.Format != "" || !strings.Contains(m.formFields()[2].label, "host event IDs") {
		t.Fatal(o, m.formFields())
	}
}

func TestEmptySensorInputAndRequiredFieldFocus(t *testing.T) {
	for _, w := range []int{46, 80} {
		m := sized(openForm(t, &fakeBackend{}, Defaults{}, TaskWatch), w, 16)
		m = fieldAt(t, m, "sensorName")
		if !strings.Contains(m.View(), "_ Type here (optional)") {
			t.Fatal(m.View())
		}
		m, _ = press(t, m, "enter")
		if m.formFields()[m.formCursor].key != "sensorFile" || !strings.Contains(m.View(), "_ Type here · e.g. eve.jsonl") || m.setupError == "" {
			t.Fatal(m.View())
		}
		m = typeText(t, m, "eve.jsonl")
		if m.formValue("sensorFile") != "eve.jsonl" || m.setupError != "" || strings.Contains(m.View(), "Type here · e.g. eve.jsonl") {
			t.Fatal(m.View())
		}
	}
}

func TestGuardedChangeShowsFullPreviewWithoutConfirming(t *testing.T) {
	for _, width := range []int{46, 80} {
		confirmed := 0
		m := sized(newModel("/evidence", nil), width, 16)
		m.step = stepConsent
		m.plan = &Plan{Title: "Change host rules", ConfirmAction: "enable native rule", Local: true, Summary: "enable demo", Preview: "title: Demo\nname: demo_test_rule", Confirm: func() { confirmed++ }, Run: finishedRunner("done", true)}
		if !strings.Contains(m.View(), "d:") || !strings.Contains(m.View(), "ctrl+y:") {
			t.Fatal(m.View())
		}
		m, _ = pressAll(t, m, "d", "enter", "y")
		if !strings.Contains(m.View(), "demo_test_rule") || confirmed != 0 || m.step != stepConsent {
			t.Fatal(m.View())
		}
		m = pressType(t, m, tea.KeyCtrlY)
		if confirmed != 1 {
			t.Fatal("guarded submit failed")
		}
		m.stopWork()
	}
}

func TestLongFormPathKeepsTheFilenameAndInsertionPointVisible(t *testing.T) {
	withProfile(t, termenv.Ascii)
	for _, width := range []int{46, 80} {
		m := sized(New("/project", &fakeBackend{}, Defaults{}).openForm(TaskHostRules), width, 16)
		m = choose(t, m, "hostRuleAction", "enable")
		path := "/" + strings.Repeat("日本語/", 22) + "reviewed-rule.yml"
		m = fill(t, m, "hostRuleFile", path)
		if m.formOptions().HostRuleFile != path || !strings.Contains(m.View(), "reviewed-rule.yml_") {
			t.Fatal(m.View())
		}
		if runewidth.StringWidth(m.editingLine(path)) > width {
			t.Fatal("focused row overflows")
		}
	}
}
