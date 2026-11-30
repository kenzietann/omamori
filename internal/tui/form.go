package tui

import (
	"maps"
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

// RuleInput is what the user types for a rule draft. Examples are event references, as reports name
// them, separated by spaces or commas. Benign is files or folders of clean logs, separated by commas.
type RuleInput struct {
	Goal     string
	Examples string
	Benign   string
	Title    string
	Level    string
}

// Options are the choices of a form that the commands take as flags. They are text: the backend reads
// the files and refuses what is wrong. An empty value means the default of the command.
type Options struct {
	AIWatch                                       AIWatchOptions
	NativeRule                                    bool
	HostRuleAction                                string
	HostRuleFile                                  string
	HostRuleName                                  string
	HostAction                                    string
	HostScope                                     string
	HostRetentionAge                              string
	HostRetentionMode, HostRawAge, HostRepeatMode string
	HostRetentionApply                            bool
	PivotSource                                   string
	PivotHash                                     string
	SensorFile                                    string
	SensorFormat                                  string
	SensorName                                    string
	IndicatorExpiry                               string
	Defender                                      DefenderOptions
	Patch                                         PatchOptions
	CoverageFilter                                string
	Navigator                                     bool
	KnownGood                                     string
	UnifiedLog                                    string
	Case                                          CaseOptions
	ExportPage                                    string
	ExportFile                                    string
	ExportType                                    string
	HuntSave                                      string
	HuntHypothesis                                string
	HuntWindow                                    string
	SavedMode                                     string
	SavedName                                     string
	HuntKind                                      string
	HuntText                                      string
	HuntSource                                    string
	HuntRun                                       string
	HuntFrom                                      string
	HuntTo                                        string
	HuntField                                     string
	HuntValue                                     string
	HuntPage                                      string
	Rules                                         string
	FileRules                                     string
	Assets                                        string
	Indicators                                    string
	Format                                        string
	Store                                         bool
	Processes                                     string
	Sockets                                       string
	Attempts                                      string
	Recording                                     string
	Kind                                          string
	Seed                                          string
	Manifest                                      string
	CatalogMode                                   string
	CatalogFilter                                 string
}

type choice struct{ value, label string }

// formField is one line of a form. A field with choices is changed with left and right, never typed.
type formField struct {
	key      string
	label    string
	limit    int
	choices  []choice
	required string
}

const pathLimit = 1000

var (
	fieldKnownGood  = formField{key: "knownGood", label: "Known-good list, optional (reviewed alerts, requires storage off)", limit: pathLimit}
	fieldUnified    = formField{key: "unified", label: "Saved macOS unified log, optional (log show export)", limit: pathLimit}
	fieldRules      = formField{key: "rules", label: "Rules folder, optional (empty: the built-in rules):", limit: pathLimit}
	fieldFileRules  = formField{key: "filerules", label: "File rules folder, optional (empty: the built-in file rules, none: no file rules):", limit: pathLimit}
	fieldAssets     = formField{key: "assets", label: "Asset list, optional (YAML: names and addresses of your machines):", limit: pathLimit}
	fieldExpiry     = formField{key: "indicatorExpiry", label: "Local MISP/STIX expiry (optional RFC3339 timestamp)", limit: 40}
	fieldIndicators = formField{key: "indicators", label: "Indicator list, optional (YAML, MISP event JSON or STIX 2.1 bundle):", limit: pathLimit}
	fieldFormat     = formField{key: "format", label: "Log format:", choices: []choice{{"", "look at the first lines"}, {"syslog", "syslog"}, {"web", "web"},
		{"json", "json"}, {"suricata", "suricata"}, {"zeek", "zeek"}, {"wazuh", "wazuh"}, {"windows", "windows"}, {"pcap", "pcap"}, {"macos", "macOS unified log"}, {"app", "app (framework logs)"}}}
	fieldStore     = formField{key: "store", label: "Store the run for search, cases and timelines:", choices: []choice{{"", "no"}, {"yes", "yes"}}}
	fieldRecording = formField{key: "recording", label: "Replay a recording, optional (recording.json; nothing is sent):", limit: pathLimit}
	fieldProcesses = formField{key: "processes", label: "Saved \"ps aux\" or \"ps -ef\" output, optional:", limit: pathLimit}
	fieldSockets   = formField{key: "sockets", label: "Saved \"ss -tulpn\" or \"netstat -tulpn\" output, optional:", limit: pathLimit}

	forms = map[string][]formField{
		TaskHostAIConfig: {aiWatchAction},
		TaskHostRules:    {hostRuleAction},
		TaskHostSIEM:     {hostAction, hostScope},
		TaskHostReview:   {hostAction, hostScope},
		TaskHashPivot:    {{key: "pivotHash", label: "Sample SHA-256", limit: 64, required: "Enter the 64-character SHA-256 hash."}, {key: "pivotSource", label: "Focus on one source (optional, e.g. sandbox or stix)", limit: 100}, {key: "huntPage", label: "Page of matching events and alerts", limit: 5}},
		TaskWatch:        watchFields,
		TaskContainment:  {defenderAction},
		TaskPatch:        {patchMode},
		TaskSavedHunts:   {savedHuntMode},
		TaskResponse:     {caseAction},
		TaskCoverage: {
			{key: "coverageFilter", label: "Technique ID or rule text (optional):", limit: 160},
			fieldRules, fieldFileRules,
			{key: "navigator", label: "Navigator layer:", choices: []choice{{"", "view in terminal"}, {"save", "save matching techniques as a layer"}}},
		},
		TaskToolReview: {
			{key: "exportType", label: "Tool export", choices: []choice{{"nmap", "Nmap · XML"}, {"trivy", "Trivy · vulnerability JSON"}, {"clamav", "ClamAV · scan log"}, {"volatility", "Volatility 3 · windows.pslist JSON"}, {"stix", "STIX 2.1 · indicator bundle"}, {"misp", "MISP · event export"}, {"sandbox", "CAPE / Cuckoo · sandbox behavior JSON"}}},
			{key: "exportFile", label: "File inside the evidence folder (e.g. reports/scan.xml)", limit: pathLimit, required: "Enter the export's path inside the evidence folder."},
			{key: "exportPage", label: "Page (25 rows per page, starts at 1)", limit: 5},
			fieldStore,
		},
		TaskHunt: {
			savedHuntMode,
			{key: "huntKind", label: "Search in", choices: []choice{{"events", "events"}, {"alerts", "alerts"}}},
			{key: "huntText", label: "Contains text (optional)", limit: 200},
			{key: "huntSource", label: "Source (optional, e.g. zeek or trivy)", limit: 100},
			{key: "huntRun", label: "Run ID (optional)", limit: 80},
			{key: "huntField", label: "Exact field (optional, e.g. src_ip)", limit: 200},
			{key: "huntValue", label: "Exact field value", limit: 500},
			{key: "huntFrom", label: "From time (optional, e.g. 2026-11-18T00:00:00Z)", limit: 35},
			{key: "huntTo", label: "Through time (optional, RFC3339)", limit: 35},
			{key: "huntPage", label: "Page (25 matches per page, starts at 1)", limit: 5},
			{key: "huntWindow", label: "Rolling window", choices: []choice{{"", "use From / Through"}, {"1h", "last hour"}, {"24h", "last 24 hours"}, {"7d", "last 7 days"}}},
			{key: "huntSave", label: "Save these filters as (optional name)", limit: 80},
			{key: "huntHypothesis", label: "Hypothesis for the saved hunt (optional)", limit: 500},
		},
		TaskDetect:           {detectionMode, fieldRules, fieldAssets, fieldIndicators, fieldExpiry, fieldFormat, fieldStore, fieldKnownGood},
		TaskAnalyze:          {detectionMode, fieldRules, fieldAssets, fieldIndicators, fieldExpiry, fieldFormat, fieldStore, fieldRecording},
		TaskForensics:        {forensicMode, fieldProcesses, fieldSockets, fieldUnified, fieldRules, fieldFileRules, fieldAssets, fieldIndicators, fieldExpiry, fieldStore, fieldKnownGood},
		TaskForensicsAnalyze: {forensicMode, fieldProcesses, fieldSockets, fieldUnified, fieldRules, fieldFileRules, fieldAssets, fieldIndicators, fieldExpiry, fieldStore, fieldRecording},
		TaskRuleDraft: {
			ruleSource,
			{key: "goal", label: "Goal, what the rule is for:", limit: 300, required: "Type what the rule is for."},
			{key: "examples", label: "Example events (like web01/auth.log:68, separated by spaces):", limit: 2000, required: "Type at least one example event, as a report names it."},
			{key: "benign", label: "Clean logs, optional (files or folders, separated by commas; the rule must match none of them):", limit: 2000},
			{key: "title", label: "Title (empty: the goal):", limit: 100},
			{key: "level", label: "Level:", choices: []choice{{"medium", "medium"}, {"informational", "informational"}, {"low", "low"}, {"high", "high"}, {"critical", "critical"}}},
			{key: "attempts", label: "Answers the AI may give (after a refusal it is told the fixed reasons):", choices: []choice{{"3", "3"}, {"1", "1"}, {"2", "2"}, {"4", "4"}, {"5", "5"}}},
			fieldFormat, fieldAssets, fieldIndicators, fieldExpiry, fieldRecording,
		},
		TaskKEV: {
			{key: "catalogMode", label: "Catalog source", choices: []choice{{"refresh", "Download the latest catalog"}, {"cached", "Search the saved catalog offline"}}},
			{key: "catalogFilter", label: "CVE, vendor or product (empty shows newest entries)", limit: 120},
		},
		TaskVerify: {{key: "manifest", label: "Manifest (manifest.json of an earlier forensic run):", limit: pathLimit, required: "Type the path of the manifest."}},
		TaskDemo: {
			{key: "kind", label: "What to make:", choices: []choice{{"", "logs of one server and a synthetic Linux system"}, {"campaign", "an attack through three hosts, with network sensor logs"}, {"benign", "a day of one server without attacks"}}},
			{key: "seed", label: "Seed, optional (a number; the same seed makes the same data):", limit: 18},
		},
	}

	formIntro = map[string][]string{
		TaskPatch:    {"Compare saved Trivy package reports. Full package inventories support version verification.", "Each review records the observed state, evidence, owner and due date in the configured store."},
		TaskResponse: {"Cases use the configured database across evidence folders."},
		TaskRuleDraft: {"The AI writes only the matching part of one rule. Omamori accepts it only if",
			"it loads, passes its tests, matches every example and is silent on days without",
			"an attack. You see the request before anything is sent."},
		TaskVerify: {"The folder is the evidence. Its files are hashed again and compared with the manifest.", "Nothing is written."},
	}
)

func hasForm(task string) bool {
	_, found := forms[task]
	return found
}

func (model Model) menuLabel(task string) string {
	for _, item := range menuItems {
		if item.task == task {
			return item.label
		}
	}

	return ""
}

func (model Model) openForm(task string) Model {
	model.settingsMode = false
	model.task = task
	if task == TaskHostRules {
		model.setField("hostRuleAction", "list")
	}
	if task == TaskHostSIEM {
		model.setField("hostRetentionApply", "preview")
		model.setField("hostRetentionMode", "status")
		model.setField("hostRepeatMode", "current")
		model.setField("hostRawAge", "")
		model.setField("hostAction", "status")
	}
	if task == TaskHostReview {
		model.setField("hostAction", "review")
	}
	model.notice = ""
	if (model.target == "" && needsFolder(task)) || model.backend == nil {
		model.notice = "There is no target folder. Start Omamori with a folder: omamori ui <folder>"
		return model
	}
	if err := model.backend.TaskReady(task); err != nil {
		model.notice = err.Error()
		return model
	}
	model.setupError = ""
	model.formCursor = 0
	model.step = stepForm

	return model
}

func (model Model) fieldValue(field formField) string {
	if field.key == "analysisMode" {
		return model.task
	}
	if field.key == "savedMode" && model.task == TaskHunt {
		return "search"
	}
	value, found := model.formValues[field.key]
	if field.key == "savedMode" && model.task == TaskSavedHunts && (!found || value == "search") {
		return "list"
	}
	if field.key == "ruleSource" && !found && model.target == "" {
		return "native"
	}
	if !found && len(field.choices) > 0 {
		return field.choices[0].value
	}

	return value
}

// formValue gives the value of a field only when the form of the current task has it, so a task never
// gets a choice that was made on the form of another task and that it does not show.
func (model Model) formValue(key string) string {
	for _, field := range model.formFields() {
		if field.key == key {
			return strings.TrimSpace(model.fieldValue(field))
		}
	}

	return ""
}

func (model Model) ruleSetup() RuleInput {
	if model.task != TaskRuleDraft {
		return RuleInput{}
	}

	return RuleInput{Goal: model.formValue("goal"), Examples: model.formValue("examples"), Benign: model.formValue("benign"),
		Title: model.formValue("title"), Level: model.formValue("level")}
}

func (model Model) formOptions() Options {
	savedMode := ""
	if model.task == TaskSavedHunts {
		savedMode = model.formValue("savedMode")
	}
	return Options{AIWatch: model.aiWatchOptions(), NativeRule: model.formValue("ruleSource") == "native", HostRuleAction: model.formValue("hostRuleAction"), HostRuleFile: model.formValue("hostRuleFile"), HostRuleName: model.formValue("hostRuleName"), HostRetentionAge: model.formValue("hostRetentionAge"), HostRetentionMode: model.formValue("hostRetentionMode"), HostRawAge: model.formValue("hostRawAge"), HostRepeatMode: model.formValue("hostRepeatMode"), HostRetentionApply: model.formValue("hostRetentionApply") == "apply", HostScope: model.formValue("hostScope"), HostAction: model.formValue("hostAction"), PivotSource: model.formValue("pivotSource"), PivotHash: model.formValue("pivotHash"), IndicatorExpiry: model.formValue("indicatorExpiry"), Defender: model.defenderOptions(), Patch: model.patchOptions(), KnownGood: model.formValue("knownGood"), UnifiedLog: model.formValue("unified"), Case: model.caseOptions(), ExportPage: model.formValue("exportPage"), ExportType: model.formValue("exportType"), ExportFile: model.formValue("exportFile"),
		HuntSave: model.formValue("huntSave"), HuntHypothesis: model.formValue("huntHypothesis"), HuntWindow: model.formValue("huntWindow"), SavedName: model.formValue("savedName"), SavedMode: savedMode,
		HuntKind: model.formValue("huntKind"), HuntText: model.formValue("huntText"), HuntSource: model.formValue("huntSource"),
		HuntFrom: model.formValue("huntFrom"), HuntTo: model.formValue("huntTo"), HuntRun: model.formValue("huntRun"), HuntField: model.formValue("huntField"), HuntValue: model.formValue("huntValue"), HuntPage: model.formValue("huntPage"),
		SensorFile: model.formValue("sensorFile"), SensorFormat: model.formValue("sensorFormat"), SensorName: model.formValue("sensorName"),
		Rules: model.formValue("rules"), FileRules: model.formValue("filerules"), Assets: model.formValue("assets"), Indicators: model.formValue("indicators"),
		Format: model.formValue("format"), Store: model.formValue("store") == "yes", Processes: model.formValue("processes"),
		Sockets: model.formValue("sockets"), Attempts: model.formValue("attempts"), Recording: model.formValue("recording"),
		Kind: model.formValue("kind"), Seed: model.formValue("seed"), Manifest: model.formValue("manifest"),
		CatalogMode: model.formValue("catalogMode"), CatalogFilter: model.formValue("catalogFilter")}
}

func (model *Model) setField(key, value string) {
	values := maps.Clone(model.formValues)
	if values == nil {
		values = map[string]string{}
	}
	if key == "hostAction" && values[key] != value {
		delete(values, "hostRetentionApply")
	}
	if key == "caseID" && values[key] != value {
		delete(values, "caseVersion")
	}
	values[key] = value
	model.formValues = values
	model.setupError = ""
}

// handleFormKey edits a form. Every key is text or a move here, so q does not quit.
func (model Model) handleFormKey(message tea.KeyMsg) (Model, tea.Cmd) {
	fields := model.formFields()
	field := fields[model.formCursor]
	value := []rune(model.fieldValue(field))
	turn := func(step int) {
		index := slices.IndexFunc(field.choices, func(option choice) bool { return option.value == string(value) })
		next := field.choices[(max(index, 0)+step+len(field.choices))%len(field.choices)].value
		if field.key == "aiWatchProvider" && next != model.fieldValue(field) {
			local := next == "ollama"
			value := ""
			if local {
				value = "auto"
			}
			model.setField("aiWatchModel", value)
			if (model.fieldValue(field) == "ollama") != local {
				for _, d := range [][3]string{{"aiWatchRate", "12", "4"}, {"watchDaily", "120000", "24000"}} {
					from, to := d[1], d[2]
					if local {
						from, to = to, from
					}
					if model.formValue(d[0]) == from {
						model.setField(d[0], to)
					}
				}
				// A provider switch always starts from the narrow cloud scope.
				if !local {
					model.setField("workflowScope", "native")
				}
			}
		}
		model.setField(field.key, next)
		switch field.key {
		case "analysisMode":
			model.task = next
		case "savedMode":
			model.task = TaskSavedHunts
			if next == "search" {
				model.task = TaskHunt
			}
		case "hostAction":
			model.task = TaskHostSIEM
			if next == "review" {
				model.task = TaskHostReview
			}
		}
	}
	switch message.Type {
	case tea.KeyEsc:
		model.setupError = ""
		model.step = stepMenu
		if model.task == TaskHostAIConfig || model.monitor.caseLink {
			model.step = stepMonitor
			model.monitor.caseLink = false
		}
	case tea.KeyUp, tea.KeyShiftTab:
		model.formCursor = moveUp(model.formCursor, len(fields))
	case tea.KeyDown, tea.KeyTab:
		model.formCursor = moveDown(model.formCursor, len(fields))
	case tea.KeyEnter:
		if model.task == TaskHostSIEM && model.formValue("hostAction") == "monitor" {
			return model.openMonitor()
		}
		if model.task == TaskHostAIConfig && (strings.HasPrefix(model.formValue("aiWatchAction"), "key-") || strings.HasPrefix(model.formValue("aiWatchAction"), "hook-")) {
			return model.openAIKey(), nil
		}
		return model.submitForm(), nil
	case tea.KeyLeft:
		if len(field.choices) > 0 {
			turn(-1)
		}
	case tea.KeyRight:
		if len(field.choices) > 0 {
			turn(1)
		}
	case tea.KeySpace:
		if len(field.choices) > 0 {
			turn(1)
		} else if len(value) < field.limit {
			model.setField(field.key, string(append(value, ' ')))
		}
	case tea.KeyBackspace:
		if len(field.choices) == 0 {
			model.setField(field.key, string(value[:max(len(value)-1, 0)]))
		}
	case tea.KeyRunes:
		if len(field.choices) == 0 {
			typed := []rune(cleanInput(string(message.Runes)))
			model.setField(field.key, string(append(value, typed[:min(len(typed), max(field.limit-len(value), 0))]...)))
		}
	}

	return model, nil
}

func (model Model) submitForm() Model {
	if model.target == "" && (model.task == TaskPatch && model.formValue("patchMode") != "history" || model.task == TaskRuleDraft && model.formValue("ruleSource") == "folder") {
		return model.openFolderEntry(menuItem{label: model.menuLabel(model.task), task: model.task}, true)
	}
	for index, field := range model.formFields() {
		if field.required != "" && model.formValue(field.key) == "" {
			model.formCursor, model.setupError = index, field.required
			return model
		}
	}
	model.setupError = ""
	var next Model
	switch {
	case model.task == TaskHostReview:
		// A quiet or unconfigured host can answer locally without a provider.
		if probe, queued := model.prepareEvidence(Setup{Task: model.task, Options: model.formOptions()}, Defaults{}); queued {
			return probe
		}
		next = model.startTask(model.task)
	case model.formValue("recording") != "":
		next = model.startReplay()
	case slices.ContainsFunc(menuItems, func(item menuItem) bool { return item.task == model.task && item.ai }):
		next = model.startTask(model.task)
	default:
		next = model.startLocal(model.task)
	}
	if next.notice != "" {
		next.step = stepForm
		next.setupError, next.notice = next.notice, ""
	}

	return next
}

// startReplay goes to the dry run of a recording. No provider, model or key is chosen: nothing is sent.
func (model Model) startReplay() Model {
	setup := Setup{Task: model.task, Replay: true, Rule: model.ruleSetup(), Options: model.formOptions()}
	if next, queued := model.prepareEvidence(setup, Defaults{}); queued {
		return next
	}
	plan, err := model.backend.Prepare(setup)
	if err != nil {
		model.notice = err.Error()
		return model
	}
	model.plan = &plan
	model.consentFull = false
	model.consentScroll = 0
	model.hasPending = false
	model.step = stepConsent

	return model
}
