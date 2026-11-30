package tui

import (
	"fmt"
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-runewidth"
)

type menuKind int

const (
	menuTask menuKind = iota
	menuOpenSettings
	menuGroup
	menuEvidenceFolder
	menuLeave
)

type menuItem struct {
	label    string
	category string
	group    string
	modeOnly bool
	note     string
	keywords string
	task     string
	ai       bool
	kind     menuKind
}

var hostMenuItem = menuItem{label: "Host SIEM", category: "Native collection", note: "Set up native collection, manage storage, or review events and alerts.", keywords: "setup install onboarding native journal linux macos unified collector daemon service start stop uninstall storage retention prune full syspolicyd", task: TaskHostSIEM}

var settingsMenuItem = menuItem{label: "Settings", category: "Configuration", note: "Manage your AI provider, model and Defender connection.", kind: menuOpenSettings}
var quitMenuItem = menuItem{label: "Quit", category: "Session", note: "Close Omamori and return to your terminal.", kind: menuLeave}

var menuItems = []menuItem{
	hostMenuItem,
	{label: "AI monitor", category: "Host SIEM", note: "Open new model findings, immediate rule signals and linked evidence.", keywords: "ai inbox machine learning notifications anomaly anomalous nefarious behaviour behavior acknowledge", task: TaskMonitor, modeOnly: true},
	{label: "Configure AI monitor", category: "Host SIEM", note: "Manage the continuous model, scope, service credentials and notifications.", keywords: "ai watcher settings provider pause resume", task: TaskHostAIConfig, modeOnly: true},
	{label: "Choose evidence folder", group: "evidence", kind: menuEvidenceFolder, note: "Choose the folder to use for file-based investigations.", keywords: "change directory target path workspace"},
	{label: "Review host alerts with AI", category: "Host SIEM", task: TaskHostReview, note: "Review native host alerts with an AI provider after inspecting its request.", ai: true, modeOnly: true},
	{label: "Exposure check", group: "evidence", category: "Data exposure", note: "Review a project for exposed secrets and personal data with AI.", keywords: "credentials pii", ai: true},
	{label: "Log triage", group: "evidence", category: "Alert triage", note: "Review SSH authentication activity in auth.log with AI.", keywords: "linux sshd login", task: TaskTriage, ai: true},
	{label: "Detect", group: "evidence", category: "Network & log detection", note: "Check logs or packet captures with local rules, with optional AI review.", keywords: "pcap zeek suricata wazuh sysmon windows dns threat intelligence sigma ioc correlation", task: TaskDetect},
	{label: "Analyze", group: "evidence", modeOnly: true, category: "Alert triage", note: "Run detection, then review alerts with AI and check its claims against evidence.", keywords: "siem pcap log correlation", task: TaskAnalyze, ai: true},
	{label: "Forensics", group: "evidence", category: "Endpoint forensics", note: "Build a hashed Linux or macOS evidence timeline, with optional AI review.", keywords: "dfir malware file signatures process socket", task: TaskForensics},
	{label: "Hunt stored evidence", group: "hunts", category: "Threat hunting", note: "Search events or alerts, save a hypothesis, or rerun a saved hunt.", keywords: "siem events logs investigation", task: TaskHunt},
	{label: "Patch verification", group: "response", category: "Vulnerability management", note: "Compare two Trivy reports and track affected packages, owners and due dates.", keywords: "CVE patch remediation baseline follow-up rescan inventory", task: TaskPatch},
	{label: "Sensor watch", group: "evidence", category: "Telemetry ingestion", note: "Follow a Suricata EVE or Wazuh alerts file while investigating in the TUI.", keywords: "continuous monitoring tail background sensor live ingestion", task: TaskWatch},
	{label: "Saved hunts", group: "hunts", modeOnly: true, category: "Threat hunting", note: "List and rerun named hypotheses over current evidence.", keywords: "saved query rolling window", task: TaskSavedHunts},
	{label: "Review tool exports", group: "evidence", category: "Network, CVEs & malware", note: "Import saved network, scanner, indicator or sandbox evidence.", keywords: "asset discovery vulnerability patch management antivirus scan memory pslist nmap trivy clamav volatility intel misp stix sandbox cape cuckoo hash", task: TaskToolReview},
	{label: "Investigate file hash", group: "hunts", category: "Malware analysis", note: "Connect a sample to stored sandbox behavior, indicators, and forensic alerts.", keywords: "sha256 pivot cape cuckoo hash intel", task: TaskHashPivot},
	{label: "CISA KEV catalog", group: "hunts", category: "Vulnerability management", note: "Review known exploited CVEs and patch guidance in the CISA catalog.", keywords: "threat intelligence download vulnerability management", task: TaskKEV},
	{label: "Incident cases", group: "response", category: "Incident response", note: "Track response notes, link alerts and review the case evidence timeline.", keywords: "dfir isolation containment recovery eradication case management checklist", task: TaskResponse},
	{label: "Defender containment", group: "response", category: "Incident response", note: "Isolate or release one Defender-managed device and track its action receipt.", keywords: "microsoft mde edr containment endpoint isolation release", task: TaskContainment},
	{label: "Forensics + AI review", group: "evidence", modeOnly: true, category: "Endpoint forensics", note: "Review alerts from a Linux or macOS evidence folder with AI.", keywords: "dfir malware artifacts timeline", task: TaskForensicsAnalyze, ai: true},
	{label: "Host detection rules", group: "rules", category: "Native detection", note: "Inspect enabled host rules or activate a reviewed rule file for native monitoring.", keywords: "profile approved activate enable disable local rules", task: TaskHostRules},
	{label: "Rule draft", group: "rules", category: "Detection engineering", note: "Draft a log rule with AI and test it against examples and benign logs.", keywords: "sigma signature behavior", task: TaskRuleDraft, ai: true},
	{label: "ATT&CK rule coverage", group: "rules", category: "Detection engineering", note: "Map rule tags to techniques and export the matching Navigator layer.", keywords: "mitre attck attack navigator subtechnique file rules", task: TaskCoverage},
	{label: "Dashboard", group: "hunts", category: "Cases & evidence", note: "Open the local web dashboard to review alerts and manage cases in your browser.", keywords: "siem case management incident timeline", task: TaskDashboard},
	{label: "Stored runs", group: "hunts", category: "Cases & evidence", note: "List saved detection runs in the configured database.", keywords: "siem log management history", task: TaskStored},
	{label: "Verify hashes", group: "evidence", category: "Evidence integrity", note: "Compare the evidence folder with a forensic SHA-256 manifest.", keywords: "dfir forensics", task: TaskVerify},
	{label: "Attack lab", group: "rules", category: "Detection validation", note: "Score detections against a fixed scenario inside the Docker lab.", keywords: "docker rules", task: TaskLab},
	{label: "Make demo data", group: "rules", category: "Detection validation", note: "Generate synthetic logs, a Linux system or a campaign for practice.", keywords: "samples scenario", task: TaskDemo},
	settingsMenuItem, quitMenuItem,
}

// The host collector is the primary entry. Workspaces and their actions are
// alphabetical; settings and exit stay at the bottom as session controls.
var workspaces = []menuItem{
	hostMenuItem,
	{label: "Cases & response", group: "response", kind: menuGroup, category: "Cases · containment · patches", note: "Manage incidents, contain devices and verify patches."},
	{label: "Evidence analysis", group: "evidence", kind: menuGroup, category: "Logs · files · forensics", note: "Detect activity, inspect artifacts or import sensor and tool evidence."},
	{label: "Hunts & intelligence", group: "hunts", kind: menuGroup, category: "Search · hashes · vulnerability intel", note: "Search evidence, rerun hunts, investigate hashes and review vulnerability intel."},
	{label: "Rules & validation", group: "rules", kind: menuGroup, category: "Rules · coverage · lab", note: "Draft and map rules, generate demo data or validate detections in the lab."},
	settingsMenuItem, quitMenuItem,
}

func groupTitle(group string) string {
	for _, item := range workspaces {
		if item.kind == menuGroup && item.group == group {
			return item.label
		}
	}
	return ""
}

func (model Model) menuMatches() []menuItem {
	if !model.menuFiltering && model.group == "" {
		return workspaces
	}
	terms := strings.Fields(strings.ToLower(model.menuQuery))
	if model.menuFiltering && len(terms) == 0 {
		return nil
	}
	var matches []menuItem
	for _, item := range menuItems {
		if !model.menuFiltering {
			if item.group == model.group && !item.modeOnly {
				matches = append(matches, item)
			}
			continue
		}

		content := strings.ToLower(strings.Join([]string{item.label, item.category, item.note, item.keywords, groupTitle(item.group)}, " "))
		if !slices.ContainsFunc(terms, func(word string) bool { return !strings.Contains(content, word) }) {
			matches = append(matches, item)
		}
	}
	rank := func(item menuItem) int {
		q := strings.ToLower(strings.TrimSpace(model.menuQuery))
		if q == "" {
			return 0
		}
		label := strings.ToLower(item.label)
		if label == q {
			return 0
		}
		if strings.Contains(label, q) || !slices.ContainsFunc(terms, func(word string) bool { return !strings.Contains(label, word) }) {
			return 1
		}
		if !item.modeOnly && (strings.EqualFold(item.category, q) || slices.ContainsFunc(terms, func(term string) bool { return strings.Contains(label, term) })) {
			return 2
		}
		if item.modeOnly {
			return 4
		}
		return 3
	}
	slices.SortStableFunc(matches, func(a, b menuItem) int {
		if delta := rank(a) - rank(b); delta != 0 {
			return delta
		}
		return strings.Compare(strings.ToLower(a.label), strings.ToLower(b.label))
	})
	return matches
}

func (model Model) handleMenuKey(key string) (Model, tea.Cmd) {
	items := model.menuMatches()
	switch key {
	case "a":
		return model.openMonitor()
	case "/":
		model.menuFiltering = true
		model.menuOrigin = model.cursor
		model.cursor = 0
		model.notice = ""
	case "esc", "left":
		if !model.menuFiltering && model.group != "" {
			model.group = ""
			model.cursor = model.groupOrigin
			model.notice = ""
		}
	case "up":
		model.cursor = moveUp(model.cursor, len(items))
		model.notice = ""
	case "down":
		model.cursor = moveDown(model.cursor, len(items))
		model.notice = ""
	case "home":
		model.cursor, model.notice = 0, ""
	case "end":
		model.cursor, model.notice = max(len(items)-1, 0), ""
	case "enter":
		if len(items) == 0 {
			break
		}
		return model.openMenuItem(items[model.cursor])
	}
	return model, nil
}

func (model Model) openMenuItem(item menuItem) (Model, tea.Cmd) {
	switch {
	case item.task == TaskMonitor:
		return model.openMonitor()
	case item.task == TaskHostAIConfig:
		return model.editAIWatch(), nil
	case item.kind == menuEvidenceFolder:
		return model.openFolderEntry(item, false), nil
	case item.kind == menuGroup:
		model.group, model.groupOrigin, model.cursor = item.group, model.cursor, 0
		model.notice = ""
		return model, nil
	case item.kind == menuOpenSettings:
		return model.openSettings(), nil
	case item.kind == menuLeave:
		model.stopWork()
		model.quitting = true
		return model, tea.Quit
	case item.task == TaskWatch && model.watchState != "":
		model.step = stepWatch
		return model, nil
	case item.kind == menuTask && needsFolder(item.task) && model.target == "":
		return model.openFolderEntry(item, true), nil
	case hasForm(item.task):
		if item.task == TaskToolReview {
			// A tool named in the menu filter selects its importer directly.
			for _, word := range strings.Fields(strings.ToLower(model.menuQuery)) {
				switch word {
				case "stix", "misp", "trivy", "nmap", "volatility", "clamav", "sandbox":
					model.setField("exportType", word)
				case "cape", "cuckoo":
					model.setField("exportType", "sandbox")
				case "pslist":
					model.setField("exportType", "volatility")
				}
			}
		}
		return model.openForm(item.task), nil
	case item.ai:
		return model.startTask(item.task), nil
	default:
		return model.startLocal(item.task), nil
	}
}

func (model Model) handleMenuFilter(message tea.KeyMsg) (Model, tea.Cmd) {
	runes := []rune(model.menuQuery)
	switch message.Type {
	case tea.KeyEsc:
		model.menuFiltering = false
		model.menuQuery, model.notice, model.cursor = "", "", model.menuOrigin
		return model, nil
	case tea.KeyBackspace:
		runes = runes[:max(len(runes)-1, 0)]
	case tea.KeyRunes:
		typed := []rune(cleanInput(string(message.Runes)))
		runes = append(runes, typed[:min(len(typed), 80-len(runes))]...)
	case tea.KeySpace:
		if len(runes) < 80 {
			runes = append(runes, ' ')
		}
	default:
		return model.handleMenuKey(message.String())
	}
	model.menuQuery, model.cursor, model.notice = string(runes), 0, ""
	return model, nil
}

func (model Model) menuView() string {
	items := model.menuMatches()
	lines := append(model.headerLines(), "")
	if model.group == "evidence" && !model.menuFiltering {
		lines = append(lines, model.targetLine("Evidence folder: "), "")
	}
	_, withMonitor := model.backend.(monitorBackend)
	if withMonitor && model.atWorkspace() && model.height > 0 && model.height <= 17 && model.watchState != "" {
		lines = model.headerLines()
	}
	if model.atWorkspace() && model.overview != "" {
		lines = append(lines, model.bodyLine(model.overview))
	}
	if withMonitor && model.atWorkspace() {
		lines = append(lines, model.monitorStatusLine("a › "))
	}
	if model.watchState != "" {
		lines = append(lines, model.dimLine("Sensor watch · "+model.watchState+" · "+model.watchSource))
	}
	title := "Workspace"
	if model.group != "" {
		title = "Workspace / " + groupTitle(model.group)
	}
	if model.menuFiltering {
		title = "Find action  /" + model.menuQuery + "_"
	}
	lines = append(lines, model.accentLine(title))

	full := []hint{{"/", "find action"}, {"up/down", "move"}, {"enter", "open"}, {"q", "quit"}}
	compact := []hint{{"/", "find"}, {"↑↓", "move"}, {"↵", "open"}, {"q", "quit"}}
	if model.menuFiltering {
		full = []hint{{"esc", "clear"}, {"up/down", "move"}, {"enter", "open"}, {"ctrl+c", "quit"}}
		compact = []hint{{"esc", "clear"}, {"↑↓", "move"}, {"↵", "open"}}
	} else if model.group != "" {
		full = []hint{{"esc", "workspaces"}, {"/", "find action"}, {"up/down", "move"}, {"enter", "open"}}
		compact = []hint{{"esc", "back"}, {"/", "find"}, {"↑↓", "move"}, {"↵", "open"}}
	}
	if withMonitor && model.atWorkspace() {
		full = append([]hint{{"a", "AI inbox"}}, full...)
		compact = []hint{{"a", "inbox"}, {"/", "find"}, {"↵", "open"}, {"q", "quit"}}
	}
	keys := model.actionFooter(full, compact)
	if len(items) == 0 && strings.TrimSpace(model.menuQuery) == "" {
		return model.plainPage(append(lines, "", model.dimLine("Type an action, tool or evidence type.")), keys)
	}
	if len(items) == 0 {
		return model.plainPage(append(lines, "", model.warnLine("No matching actions."), model.dimLine("Try a task, tool or evidence type.")), keys)
	}
	item := items[model.cursor]
	detail := item.note
	if model.notice != "" {
		detail = strings.ReplaceAll(safeText(model.notice), "\n", " ")
	}
	info := wrapLine(detail, model.width)
	// Reserve space for a selectable row and the keys even when a path or error is very long.
	if model.height > 0 {
		limit := min(len(info), max(1, min(3, model.height-len(lines)-4)))
		if model.atWorkspace() && model.height >= 16 && !model.showWordmark() {
			limit = min(limit, max(1, model.height-len(lines)-len(items)-3))
		}
		if limit < len(info) {
			info = append(info[:limit-1], model.truncate(strings.Join(info[limit-1:], " "), 0))
		}
	}
	room := len(items)
	if model.height > 0 {
		room = max(1, model.height-len(lines)-len(info)-3)
	}
	first, last := visibleRange(model.cursor, len(items), room)
	if last-first < len(items) || model.menuFiltering {
		index := len(lines) - 1

		count := fmt.Sprintf("  %d/%d", model.cursor+1, len(items))
		if model.width == 0 || model.width > len(count) {
			lines[index] = styleAccent.Render(model.truncate(title, len(count))) + styleDim.Render(count)
		}
	}
	for i := first; i < last; i++ {
		row := items[i]
		mark, style := idleMarker, styleBody
		if i == model.cursor {
			mark, style = selectMarker, styleSelected
		}
		line := style.Render(model.truncate(mark+row.label, 0))
		if row.kind == menuGroup {
			line = style.Render(model.truncate(mark+row.label+"  ›", 0))
			if model.width == 0 || model.width >= 65 {
				const labelWidth = 28
				line += styleDim.Render(strings.Repeat(" ", max(1, labelWidth-runewidth.StringWidth(mark+row.label+"  ›"))) + model.truncate(row.category, labelWidth))
			}
		} else if model.menuFiltering && (model.width == 0 || model.width >= 60) {
			const labelWidth = 29
			line += styleDim.Render(strings.Repeat(" ", max(1, labelWidth-runewidth.StringWidth(mark+row.label))) + model.truncate(row.category, labelWidth))
		}
		lines = append(lines, line)
	}
	lines = append(lines, "")
	for _, line := range info {
		if model.notice != "" {
			lines = append(lines, model.warnLine(line))
		} else {
			lines = append(lines, model.bodyLine(line))
		}
	}
	return model.plainPage(lines, keys)
}
