package tui

import (
	"strconv"
	"strings"
	"unicode"

	"github.com/mattn/go-runewidth"
)

const (
	selectMarker = "❯ "
	idleMarker   = "  "
)

type hint struct {
	key         string
	description string
}

func safeText(text string) string {
	text = strings.ToValidUTF8(text, "?")

	return strings.Map(func(character rune) rune {
		switch {
		case character == '\n':
			return character
		case character == '\t':
			return ' '
		case unicode.IsControl(character), unicode.Is(unicode.Cf, character):
			return '?'
		}

		return character
	}, text)
}

// truncate cuts by display width, because a Japanese character takes two columns.
// The cut happens before any color is added, so a color code is never cut in half.
func (model Model) truncate(text string, reserved int) string {
	if model.width <= 0 {
		return text
	}

	return runewidth.Truncate(text, max(model.width-reserved, 1), "…")
}

// Keep the insertion point visible while editing a value wider than its row.
func (model Model) editingLine(value string) string {
	text := strings.ReplaceAll(safeText(value), "\n", "?") + "_"
	if model.width > 0 {
		room := model.width - runewidth.StringWidth(selectMarker)
		if room < 2 {
			return "_"
		}
		if extra := runewidth.StringWidth(text) - room; extra > 0 {
			text = runewidth.TruncateLeft(text, extra+1, "…")
		}
	}
	return selectMarker + text
}

func (model Model) footer(hints ...hint) string {
	plain := make([]string, len(hints))
	for index, current := range hints {
		plain[index] = current.key + ": " + current.description
	}
	joined := strings.Join(plain, "   ")

	if model.width > 0 && runewidth.StringWidth(joined) > model.width {
		return styleDim.Render(model.truncate(joined, 0))
	}

	styled := make([]string, len(hints))
	for index, current := range hints {
		styled[index] = styleAccent.Render(current.key) + styleDim.Render(": "+current.description)
	}

	return strings.Join(styled, "   ")
}

// Action footers keep the primary action and exit first. Optional hints are shown
// only when the entire key and description fit on the same terminal row.
func (model Model) actionFooter(wide, compact []hint) string {
	hints, gap := wide, "   "
	if model.width > 0 && model.width < 60 {
		hints, gap = compact, "  "
	}
	var parts []string
	used := 0
	for _, h := range hints {
		width := runewidth.StringWidth(h.key + ": " + h.description)
		if len(parts) != 0 {
			width += len(gap)
		}
		if model.width > 0 && used+width > model.width {
			continue
		}
		parts = append(parts, styleAccent.Render(h.key)+styleDim.Render(": "+h.description))
		used += width
	}
	if len(parts) == 0 {
		return styleAccent.Render(model.truncate(hints[0].key, 0))
	}
	return strings.Join(parts, gap)
}

func (model Model) bodyLine(text string) string { return styleBody.Render(model.truncate(text, 0)) }
func (model Model) dimLine(text string) string {
	return styleDim.Render(model.truncate(safeText(text), 0))
}
func (model Model) warnLine(text string) string {
	return styleWarn.Render(model.truncate(safeText(text), 0))
}
func (model Model) accentLine(text string) string {
	return styleAccent.Render(model.truncate(safeText(text), 0))
}

func visibleRange(cursor, total, room int) (first, last int) {
	room = min(max(room, 1), total)
	first = min(max(cursor-room/2, 0), total-room)

	return first, first + room
}

func (model Model) room(otherLines int) int {
	if model.height <= 0 {
		return 1 << 20
	}

	return max(model.height-otherLines, 3)
}

func (model Model) choiceList(labels []string, cursor, room int, dim ...int) []string {
	first, last := visibleRange(cursor, len(labels), room)

	body := make([]string, 0, last-first)
	for index := first; index < last; index++ {
		marker, style := idleMarker, styleBody
		switch {
		case index == cursor:
			marker, style = selectMarker, styleSelected
		case containsIndex(dim, index):
			style = styleDim
		}
		body = append(body, style.Render(model.truncate(marker+safeText(labels[index]), 0)))
	}

	return body
}

func containsIndex(indexes []int, index int) bool {
	for _, candidate := range indexes {
		if candidate == index {
			return true
		}
	}

	return false
}

func (model Model) page(lead []string, labels []string, cursor int, trail []string, keys string, dim ...int) string {
	room := model.room(len(lead) + len(trail) + 2)

	lines := append([]string{}, lead...)
	lines = append(lines, model.choiceList(labels, cursor, room, dim...)...)
	lines = append(lines, trail...)
	lines = append(lines, "", keys)

	return strings.Join(lines, "\n")
}

// plainPage is a page without a list.
func (model Model) plainPage(lines []string, keys string) string {
	return strings.Join(append(append([]string{}, lines...), "", keys), "\n")
}

func (model Model) View() string {
	if model.quitting {
		return ""
	}
	if model.screen == reportScreen {
		return model.reportView()
	}
	if model.screen == runScreen {
		return model.runView()
	}

	switch model.step {
	case stepProvider:
		return model.providerView()
	case stepModel:
		if model.modelTyping {
			return model.entryView()
		}

		return model.modelView()
	case stepKey:
		return model.entryView()
	case stepReasoning:
		return model.reasoningView()
	case stepConsent:
		return model.consentView()
	case stepSettings:
		return model.settingsView()
	case stepMonitor:
		return model.monitorView()
	case stepAIKey:
		return model.aiKeyView()
	case stepDefenderConnection:
		return model.defenderConnectionView()
	case stepEvidenceFolder:
		return model.folderView()
	case stepWatch:
		return model.watchView()
	case stepPreparing:
		return model.preparationView()
	case stepForm:
		return model.formView()
	}

	return model.menuView()
}

func providerStatus(choice Choice) string {
	switch {
	case choice.Local:
		return "no key needed"
	case choice.KeyFound:
		return "key found in " + choice.KeyEnv
	case choice.KeySaved:
		return "key saved in your Keychain"
	}

	return "needs a key (" + choice.KeyEnv + ")"
}

func (model Model) targetLine(label string) string {
	line := model.truncate(label+strings.ReplaceAll(safeText(model.target), "\n", "?"), 0)
	if rest, isLonger := strings.CutPrefix(line, label); isLonger {
		return styleDim.Render(label) + styleBody.Render(rest)
	}

	return styleDim.Render(line)
}

func (model Model) providerView() string {
	lead := []string{model.oneLineHeader(), "", model.accentLine("Choose the AI provider"), ""}
	trail := []string{"", model.dimLine("Your files are cleaned before anything is sent. You will see the first request before you confirm.")}

	labels := make([]string, len(model.choices))
	for index, choice := range model.choices {
		labels[index] = choice.Name + "   " + providerStatus(choice)
	}

	return model.page(lead, labels, model.providerCursor, trail,
		model.footer(hint{"up/down", "move"}, hint{"enter", "choose"}, hint{"esc", "back"}, hint{"q", "quit"}))
}

func (model Model) entryView() string {
	chosen := model.choices[model.providerCursor]
	lines := []string{model.oneLineHeader(), "", model.accentLine("Provider: " + chosen.Name), ""}

	if model.step == stepModel {
		lines = append(lines, model.bodyLine("Model name:"),
			styleSelected.Render(model.truncate(selectMarker+safeText(string(model.modelInput))+"_", 0)), "")
		if model.modelsNotice != "" {
			lines = append(lines, model.dimLine(model.modelsNotice))
		} else {
			lines = append(lines, model.dimLine("Type the exact model name from the documentation of the provider."))
		}
	} else {
		keyText := "This system cannot save keys. The key stays in memory only. It is never shown or logged."
		if model.backend != nil && model.backend.KeysCanBeSaved() {
			keyText = "After it works, the key is saved in your Keychain, so you type it once. It is never shown or logged."
		}
		// The key is shown as dots and never as text.
		lines = append(lines, model.bodyLine("API key (hidden):"),
			styleSelected.Render(model.truncate(selectMarker+strings.Repeat("•", min(len(model.keyInput), 40))+"_", 0)), "",
			model.dimLine(keyText))
		if chosen.KeyEnv != "" {
			lines = append(lines, model.dimLine("To skip this step next time, set "+chosen.KeyEnv+" before you start."))
		}
	}
	if model.setupError != "" {
		lines = append(lines, "", model.warnLine(model.setupError))
	}

	return model.plainPage(lines, model.footer(hint{"enter", "next"}, hint{"esc", "back"}, hint{"ctrl+c", "quit"}))
}

func (model Model) modelView() string {
	chosen := model.choices[model.providerCursor]
	lead := []string{model.oneLineHeader(), "", model.accentLine("Provider: " + chosen.Name), ""}

	if model.modelsLoading {
		return model.plainPage(append(lead, model.dimLine("Getting the list of models from "+chosen.Name+"...")),
			model.footer(hint{"esc", "back"}, hint{"ctrl+c", "quit"}))
	}

	lead = append(lead, model.bodyLine("Choose the model:"))
	if model.keyNotice != "" {
		lead = append(lead, model.dimLine(model.keyNotice))
	}
	var trail []string
	if model.setupError != "" {
		trail = []string{"", model.warnLine(model.setupError)}
	}

	labels := append(append([]string{}, model.models...), "Type a model name myself")

	return model.page(lead, labels, model.modelCursor, trail,
		model.footer(hint{"up/down", "move"}, hint{"enter", "choose"}, hint{"esc", "back"}, hint{"q", "quit"}))
}

func (model Model) reasoningView() string {
	chosen := model.choices[model.providerCursor]
	lead := []string{model.oneLineHeader(), "", model.accentLine("Provider: " + chosen.Name), model.accentLine("Model: " + string(model.modelInput)), "",
		model.bodyLine("Choose how much the AI reasons:")}
	trail := []string{"", model.dimLine("Not every model supports every level. The default is the safest choice.")}
	if model.setupError != "" {
		trail = append(trail, "", model.warnLine(model.setupError))
	}

	labels := make([]string, len(model.reasonChoices))
	for index, choice := range model.reasonChoices {
		labels[index] = choice.Label
	}

	return model.page(lead, labels, model.reasonCursor, trail,
		model.footer(hint{"up/down", "move"}, hint{"enter", "choose"}, hint{"esc", "back"}, hint{"q", "quit"}))
}

func (model Model) settingsView() string {
	provider, key := "(not chosen)", ""
	for _, choice := range model.choices {
		if choice.ID == model.defaults.ProviderID {
			provider, key = choice.Name, providerStatus(choice)
		}
	}
	modelName, level := "(not chosen)", "provider default"
	if model.defaults.Model != "" {
		modelName = model.defaults.Model
	}
	if model.defaults.Reasoning != "" {
		level = model.defaults.Reasoning
	}

	lead := []string{model.oneLineHeader(), "", model.accentLine("Settings"), "",
		model.bodyLine("Provider:   " + safeText(provider)),
		model.bodyLine("Model:      " + safeText(modelName)),
		model.bodyLine("Reasoning:  " + safeText(level))}
	if key != "" {
		lead = append(lead, model.bodyLine("API key:    "+safeText(key)))
	}
	if connector, ok := model.backend.(defenderSettings); ok {
		source, _, _ := connector.DefenderConnection()
		lead = append(lead, model.bodyLine("Defender credentials: "+source))
	}
	lead = append(lead, "")

	var trail []string
	if model.notice != "" {
		trail = []string{"", model.accentLine(model.notice)}
	}

	items := model.settingsItems()
	labels := make([]string, len(items))
	for index, item := range items {
		labels[index] = item.label
	}

	return model.page(lead, labels, model.settingsCursor, trail,
		model.footer(hint{"up/down", "move"}, hint{"enter", "choose"}, hint{"esc", "back"}, hint{"q", "quit"}))
}

type shownLine struct {
	text string
}

// wrapLine cuts a line into pieces that fit the width. It cuts at a space when it can, and by width
// when a word is longer than the line, because a Japanese character takes two columns.
func wrapLine(text string, width int) []string {
	if width <= 0 || runewidth.StringWidth(text) <= width {
		return []string{text}
	}

	var pieces []string
	runes := []rune(text)
	for len(runes) > 0 {
		used, cut, lastSpace := 0, 0, -1
		for cut < len(runes) {
			next := runewidth.RuneWidth(runes[cut])
			if used+next > width && cut > 0 {
				break
			}
			used += next
			if runes[cut] == ' ' {
				lastSpace = cut
			}
			cut++
		}
		if cut < len(runes) && lastSpace > 0 {
			pieces = append(pieces, string(runes[:lastSpace]))
			runes = runes[lastSpace+1:]
			continue
		}
		pieces = append(pieces, string(runes[:cut]))
		runes = runes[cut:]
	}

	return pieces
}

// consentLead is the lines above the dry run on the dry run page.
func (model Model) consentLead() []string {
	consent := ""
	if model.plan != nil {
		consent = model.plan.ConsentText
	}

	heading := "Please confirm before anything is sent"
	if model.plan != nil && model.plan.ConfirmAction != "" {
		heading = "Confirm " + model.plan.ConfirmAction
	} else if model.plan != nil && model.plan.Download {
		heading = "Download the CISA KEV catalog?"
	} else if model.plan != nil && model.plan.Local {
		heading = "Please confirm. This runs on this computer, and nothing is sent"
	}

	return []string{model.oneLineHeader(), "", model.accentLine(heading), "",
		model.warnLine(consent), "", model.dimLine(model.dryRunTitle()), ""}
}

func (model Model) consentBody() []shownLine {
	if model.plan == nil {
		return nil
	}
	text := model.plan.Preview
	if model.plan.Summary != "" && !model.consentFull {
		text = model.plan.Summary
	}

	var shown []shownLine
	for _, line := range strings.Split(safeText(text), "\n") {
		for _, piece := range wrapLine(line, model.width) {
			shown = append(shown, shownLine{text: piece})
		}
	}

	return shown
}

func (model Model) consentViewHeight() int {
	if model.height <= 0 {
		return max(len(model.consentBody()), 1)
	}

	return max(model.height-len(model.consentLead())-2, 1)
}

func (model Model) maxConsentScroll() int {
	return max(len(model.consentBody())-model.consentViewHeight(), 0)
}

func (model Model) dryRunTitle() string {
	if model.plan != nil && model.plan.ConfirmAction != "" {
		return "Action details"
	}
	if model.plan != nil && model.plan.Download {
		return "Download details"
	}
	if model.plan != nil && model.plan.Local {
		return "Nothing has been done yet. This is what the run will do:"
	}
	if model.plan != nil && model.plan.Summary != "" && !model.consentFull {
		return "Nothing has been sent yet. This is a summary of the first request:"
	}

	return "Nothing has been sent yet. This is the dry run:"
}

func (model Model) consentView() string {
	lines := model.consentLead()

	body := model.consentBody()
	start := min(model.consentScroll, model.maxConsentScroll())
	end := min(start+model.consentViewHeight(), len(body))
	for _, line := range body[start:end] {
		lines = append(lines, styleBody.Render(model.truncate(line.text, 0)))
	}

	action, short := hint{"enter", "send and start"}, hint{"↵", "send"}
	if model.plan != nil {
		switch {
		case model.plan.ConfirmAction != "":
			action, short = hint{"ctrl+y", model.plan.ConfirmAction}, hint{"ctrl+y", "confirm"}
		case model.plan.Download:
			action, short = hint{"enter", "download"}, hint{"↵", "download"}
		case model.plan.Local:
			action, short = hint{"enter", "start"}, hint{"↵", "start"}
		}
	}
	wide := []hint{action, {"esc", "cancel"}}
	compact := []hint{short, {"esc", "cancel"}}
	if model.plan.hasDetails() {
		label, abbreviation := "full request", "details"
		if model.plan.ConfirmAction != "" {
			label = "full preview"
		}
		if model.consentFull {
			label, abbreviation = "summary", "summary"
		}
		wide = append(wide, hint{"d", label})
		compact = append(compact, hint{"d", abbreviation})
	}
	if start > 0 || end < len(body) {
		wide = append(wide, hint{"up/down", "scroll"})
		compact = append(compact, hint{"↑↓", "scroll"})
	}
	return model.plainPage(lines, model.actionFooter(append(wide, hint{"q", "quit"}), append(compact, hint{"q", "quit"})))
}

var spinnerFrames = []string{"✻", "✽", "✶", "✳"}

// runView is the only line that stays at the bottom of the normal terminal. It has no frame,
// because the output above it is what matters, and it is not a chat.
func (model Model) runView() string {
	if !model.running {
		return model.actionFooter([]hint{{"enter", "back to the menu"}, {"r", "read report"}, {"q", "quit"}}, []hint{{"r", "report"}, {"↵", "menu"}, {"q", "quit"}})
	}

	title, style := "Running: "+model.runningTitle(), styleAccent
	if model.label != "" {
		title += " · " + safeText(model.label)
	}
	if model.cancelling {
		title, style = "Cancelling... waiting for the current step to stop", styleWarn
	}
	mark := spinnerFrames[model.frame%len(spinnerFrames)]

	// The line is cut once, as a whole, so that it never goes over the width.
	keys := "  (esc: cancel, q: quit)"
	if model.task == TaskContainment {
		keys = "  (esc: stop waiting, q: quit)"
		if model.cancelling {
			title = "Stopping the local wait"
		}
	}
	if !model.cancelling && model.progress.download {
		return model.accentLine(mark+" "+model.progress.transferText()) + "\n" + model.footer(hint{"esc", "cancel"}, hint{"q", "quit"})
	}
	if !model.cancelling && !model.localRun && (model.progress.maxRequests > 0 || model.progress.maxTokens > 0) {
		title += "  Budget " + progressBar(model.progress.percent()) + " " + strconv.Itoa(model.progress.percent()) + "%  " + model.progress.summary()
	}
	line := model.truncate(mark+" "+title+keys, 0)
	if first, found := strings.CutSuffix(line, keys); found {
		return style.Render(first) + styleDim.Render(keys)
	}

	return style.Render(line)
}

func (model Model) formView() string {
	lead := []string{model.oneLineHeader(), "", model.accentLine(model.menuLabel(model.task))}
	if model.task == TaskHostAIConfig {
		line := "Ollama runs on this host. Auto uses an installed local model."
		p := model.formValue("aiWatchProvider")
		if p != "" && p != "ollama" {
			line = "Cloud mode sends recurring sanitized evidence after confirmation."
		}
		for _, part := range wrapLine(line, model.width) {
			lead = append(lead, model.dimLine(part))
		}
		if strings.HasPrefix(model.formValue("aiWatchAction"), "hook-") {
			text := "No notification hook configured."
			if model.aiWebhookHost != "" {
				text = "Current destination · " + model.aiWebhookHost
			}
			lead = append(lead, model.dimLine(text))
		}
		if model.aiWatchNotice != "" {
			for _, part := range wrapLine(model.aiWatchNotice, model.width) {
				lead = append(lead, model.bodyLine(part))
			}
		}
	} else if hostTask(model.task) {
		line := "First visit? Choose Set up native collection."
		switch model.formValue("hostAction") {
		case "setup":
			line = "Install host collection with local AI monitoring."
		case "events", "alerts":
			line = "Read recent observations from the local host store."
		case "review":
			line = "Review recent host alerts and their linked evidence."
		case "retention":
			line = "Manage the 4 GiB store, preview cleanup and see how many repeats were grouped."
		case "stop", "start", "uninstall":
			line = "Review the service and scope before applying changes."
		}
		lead = append(lead, model.dimLine(line))
	} else if model.target != "" && (needsFolder(model.task) || model.task == TaskPatch || model.task == TaskRuleDraft && model.formValue("ruleSource") == "folder") {
		lead = append(lead, model.targetLine("Folder: "))
	}
	lead = append(lead, "")
	for _, line := range formIntro[model.task] {
		lead = append(lead, model.dimLine(line))
	}
	if len(formIntro[model.task]) > 0 {
		lead = append(lead, "")
	}
	var trail []string
	if model.setupError != "" {
		trail = []string{model.warnLine(model.setupError)}
	}
	fields := model.formFields()
	first, last := visibleRange(model.formCursor, len(fields), max(model.room(len(lead)+len(trail)+2)/3, 1))
	lines := append([]string{}, lead...)
	for index := first; index < last; index++ {
		field := fields[index]
		marker, style := idleMarker, styleBody
		text := safeText(model.fieldValue(field))
		if len(field.choices) > 0 {
			label := field.choices[0].label
			for _, option := range field.choices {
				if option.value == model.fieldValue(field) {
					label = option.label
				}
			}
			text = "‹ " + label + " ›"
		}
		focused := index == model.formCursor
		if focused {
			marker, style = selectMarker, styleSelected
		}
		if len(field.choices) == 0 {
			if text == "" {
				text = emptyInput(field, focused)
				if !focused {
					style = styleDim
				}
			}
		}
		line := model.truncate(marker+text, 0)
		if focused && len(field.choices) == 0 && model.fieldValue(field) != "" {
			line = model.editingLine(model.fieldValue(field))
		}
		lines = append(lines, model.bodyLine(field.label), style.Render(line), "")
	}
	if first > 0 || last < len(fields) {
		lines[len(lines)-1] = model.dimLine("More fields above or below · " + strconv.Itoa(model.formCursor+1) + "/" + strconv.Itoa(len(fields)))
	}
	lines = append(lines, trail...)

	if model.width > 0 && model.width < 60 {
		keys := []hint{{"tab", "field"}, {"↵", "review"}, {"esc", "back"}}
		if len(fields[model.formCursor].choices) != 0 {
			keys = append([]hint{{"←→", "set"}}, keys...)
		}
		return model.plainPage(lines, model.footer(keys...))
	}
	keys := []hint{{"tab", "field"}, {"enter", "review"}, {"esc", "back"}}
	if len(fields[model.formCursor].choices) != 0 {
		keys = append([]hint{{"←/→", "change"}}, keys...)
	}
	return model.plainPage(lines, model.footer(append(keys, hint{"ctrl+c", "quit"})...))
}

func emptyInput(field formField, focused bool) string {
	placeholder := ""
	switch field.key {
	case "sensorFile":
		placeholder = "e.g. eve.jsonl"
	case "exportFile":
		placeholder = "e.g. reports/scan.json"
	case "hostRetentionAge":
		placeholder = "default 30d"
	}
	if focused {
		if placeholder != "" {
			return "_ Type here · " + placeholder
		}
		if field.required == "" {
			return "_ Type here (optional)"
		}
		return "_ Type here"
	}
	if placeholder != "" {
		return placeholder
	}
	if field.required != "" {
		return "Required"
	}
	return "—"
}
