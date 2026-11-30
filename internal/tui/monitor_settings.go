package tui

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
)

type AIWatchOptions struct {
	MaxTokensPerDay, WorkflowScope, InvestigationRun                      string
	Action, Provider, Model, MinLevel, MaxPerHour, MaxTokens, WebhookHost string
	Desktop                                                               bool
}
type aiWatchSettingsBackend interface {
	AIWatchSettings() (AIWatchOptions, error)
}
type watchKeyBackend interface {
	AIWatchHasKey(string) bool
	PreviewAIWatchKey(provider string, value []rune) (string, error)
	SaveAIWatchKey(context.Context, string, []rune) error
	ForgetAIWatchKey(context.Context, string) error
}

var watchProviderChoices = []choice{
	{"ollama", "Ollama · on this host"}, {"openai", "OpenAI · cloud"}, {"anthropic", "Anthropic · cloud"}, {"gemini", "Gemini · cloud"}, {"mistral", "Mistral · cloud"}, {"groq", "Groq · cloud"}, {"together", "Together · cloud"}, {"deepseek", "DeepSeek · cloud"}, {"xai", "xAI · cloud"}, {"openrouter", "OpenRouter · cloud"},
}
var (
	aiWatchAction   = formField{key: "aiWatchAction", label: "Action", choices: []choice{{"configure", "Configure continuous analysis"}, {"pause", "Pause AI monitoring"}, {"resume", "Resume AI monitoring"}, {"queue", "Queue a saved investigation"}, {"key-save", "Set a service API key"}, {"key-forget", "Forget a service API key"}, {"hook-save", "Set an HTTPS notification hook"}, {"hook-forget", "Forget notification hook"}}}
	aiWatchProvider = formField{key: "aiWatchProvider", label: "Provider", choices: watchProviderChoices}
	aiKeyProvider   = formField{key: "aiKeyProvider", label: "Cloud provider for service key", choices: watchProviderChoices[1:]}
)

func (m Model) aiWatchFields() []formField {
	switch m.fieldValue(aiWatchAction) {
	case "queue":
		return []formField{aiWatchAction, {key: "investigationRun", label: "Stored run ID from the investigation report", required: "Enter the stored investigation run ID.", limit: 80}}
	case "pause", "resume", "hook-save", "hook-forget":
		return []formField{aiWatchAction}
	case "key-save", "key-forget":
		return []formField{aiWatchAction, aiKeyProvider}
	default:
		return []formField{aiWatchAction, aiWatchProvider,
			{key: "aiWatchModel", label: "Model (auto discovers an installed local model)", limit: 200, required: "Enter the model to use."},
			{key: "aiWatchLevel", label: "Notification severity", choices: []choice{{"medium", "Medium and above"}, {"high", "High and above"}, {"critical", "Critical only"}, {"low", "Low and above"}}},
			{key: "workflowScope", label: "Review sources", choices: []choice{{"native", "Native host only"}, {"native+sensors", "Native host and priority sensor alerts"}, {"native+investigations", "Native, sensors and explicitly queued investigations"}}},
			{key: "watchDaily", label: "Maximum combined tokens per UTC day", limit: 10, required: "Enter a daily token budget."},
			{key: "aiWatchRate", label: "Maximum model requests per hour", limit: 6, required: "Enter the hourly request limit."},
			{key: "aiWatchTokens", label: "Maximum output tokens per request", limit: 6, required: "Enter the output token limit."},
			{key: "aiWatchDesktop", label: "Desktop notifications", choices: []choice{{"yes", "On"}, {"no", "Off · inbox only"}}},
		}
	}
}
func (m Model) aiWatchOptions() AIWatchOptions {
	if m.task != TaskHostAIConfig {
		return AIWatchOptions{}
	}
	return AIWatchOptions{InvestigationRun: m.formValue("investigationRun"), MaxTokensPerDay: m.formValue("watchDaily"), WorkflowScope: m.formValue("workflowScope"), Action: m.formValue("aiWatchAction"), Provider: m.formValue("aiWatchProvider"), Model: m.formValue("aiWatchModel"), MinLevel: m.formValue("aiWatchLevel"), MaxPerHour: m.formValue("aiWatchRate"), MaxTokens: m.formValue("aiWatchTokens"), Desktop: m.formValue("aiWatchDesktop") == "yes"}
}
func (m Model) editAIWatch() Model {
	s := AIWatchOptions{Provider: "ollama", Model: "auto", MinLevel: "medium", MaxTokensPerDay: "120000", WorkflowScope: "native+sensors", MaxPerHour: "12", MaxTokens: "384", Desktop: true}
	m.setupError, m.aiWatchNotice, m.notice = "", "", ""
	if b, ok := m.backend.(aiWatchSettingsBackend); ok {
		cfg, err := b.AIWatchSettings()
		if err != nil {
			m.monitor.problem = "The AI monitor configuration could not be read. Check the local service configuration."
			m.step = stepMonitor
			return m
		}
		s = cfg
	}
	if s.MaxTokensPerDay == "" {
		s.MaxTokensPerDay = "120000"
		if s.Provider != "ollama" {
			s.MaxTokensPerDay = "24000"
		}
	}
	if s.WorkflowScope == "" {
		s.WorkflowScope = "native"
	}
	m.aiWebhookHost = oneLine(s.WebhookHost)
	desktop := "no"
	if s.Desktop {
		desktop = "yes"
	}
	for k, v := range map[string]string{"watchDaily": s.MaxTokensPerDay, "workflowScope": s.WorkflowScope, "aiWatchAction": "configure", "aiWatchProvider": s.Provider, "aiWatchModel": s.Model, "aiWatchLevel": s.MinLevel, "aiWatchRate": s.MaxPerHour, "aiWatchTokens": s.MaxTokens, "aiWatchDesktop": desktop} {
		m.setField(k, v)
	}
	p := s.Provider
	if !slices.ContainsFunc(watchProviderChoices[1:], func(c choice) bool { return c.value == p }) {
		p = "openai"
	}
	m.setField("aiKeyProvider", p)
	m.task, m.step, m.formCursor = TaskHostAIConfig, stepForm, 0
	return m
}

type aiKeyDraft struct {
	action, provider, destination string
	key                           []rune
	review, busy, exists          bool
	cancel                        context.CancelFunc
}
type aiKeyResult struct {
	draft *aiKeyDraft
	err   error
}

func (m *Model) clearAIKey() {
	if d := m.aiKey; d != nil {
		clear(d.key)
		d.key = nil
		if d.cancel != nil {
			d.cancel()
		}
		m.aiKey = nil
	}
}
func (m Model) openAIKey() Model {
	b, ok := m.backend.(watchKeyBackend)
	if !ok {
		m.setupError = "The service key store is unavailable."
		return m
	}
	p := m.formValue("aiKeyProvider")
	action := m.formValue("aiWatchAction")
	destination := p
	if strings.HasPrefix(action, "hook-") {
		p = "webhook"
		destination = m.aiWebhookHost
		action = "key-" + strings.TrimPrefix(action, "hook-")
	}
	d := &aiKeyDraft{action: action, provider: p, destination: destination, exists: b.AIWatchHasKey(p)}
	if d.action == "key-forget" && !d.exists {
		m.setupError = "No service key is stored for this provider."
		if p == "webhook" {
			m.setupError = "No notification hook is configured."
		}
		return m
	}
	d.review = d.action == "key-forget"
	if !d.review {
		d.key = make([]rune, 0, 4096)
	}
	m.aiKey, m.step, m.setupError = d, stepAIKey, ""
	return m
}
func (m Model) aiKeyInput(k tea.KeyMsg) (Model, tea.Cmd) {
	d := m.aiKey
	if d == nil {
		m.step = stepForm
		return m, nil
	}
	if d.busy {
		return m, nil
	}
	switch k.Type {
	case tea.KeyEsc:
		m.clearAIKey()
		m.step, m.setupError = stepForm, ""
	case tea.KeyCtrlY:
		if !d.review {
			return m, nil
		}
		key := slices.Clone(d.key)
		clear(d.key)
		d.key = nil
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		b := m.backend.(watchKeyBackend)
		d.cancel, d.busy = cancel, true
		return m, func() tea.Msg {
			defer cancel()
			defer clear(key)
			var err error
			if d.action == "key-forget" {
				err = b.ForgetAIWatchKey(ctx, d.provider)
			} else {
				err = b.SaveAIWatchKey(ctx, d.provider, key)
			}
			return aiKeyResult{d, err}
		}
	case tea.KeyEnter:
		if !d.review {
			if len(d.key) == 0 {
				m.setupError = "Enter the service API key."
				if d.provider == "webhook" {
					m.setupError = "Enter the HTTPS notification URL."
				}
				return m, nil
			}
			target, err := m.backend.(watchKeyBackend).PreviewAIWatchKey(d.provider, d.key)
			if err != nil {
				m.setupError = "Enter a valid service key."
				if d.provider == "webhook" {
					m.setupError = "Enter a valid HTTPS notification URL."
				}
				return m, nil
			}
			if d.provider == "webhook" && (target == "" || strings.ContainsAny(target, "/\\?#@ \r\n\t")) {
				m.setupError = "The destination host could not be verified."
				return m, nil
			}
			d.destination = oneLine(target)
			d.review = true
			m.setupError = ""
		}
	case tea.KeyCtrlU:
		if !d.review {
			clear(d.key)
			d.key = d.key[:0]
			m.setupError = ""
		}
	case tea.KeyBackspace:
		if !d.review && len(d.key) > 0 {
			d.key[len(d.key)-1] = 0
			d.key = d.key[:len(d.key)-1]
		}
	case tea.KeySpace:
		if !d.review {
			m.setupError = "Remove spaces and control characters."
		}
	case tea.KeyRunes:
		if d.review {
			return m, nil
		}
		if len(k.Runes)+len(d.key) > cap(d.key) {
			m.setupError = "This value exceeds the supported key length."
			return m, nil
		}
		for _, r := range k.Runes {
			if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				m.setupError = "Remove spaces and control characters."
				return m, nil
			}
		}
		d.key = append(d.key, k.Runes...)
		m.setupError = ""
	}
	return m, nil
}
func (m Model) savedAIKey(msg aiKeyResult) Model {
	if msg.draft != m.aiKey || m.quitting {
		return m
	}
	p, op, destination := m.aiKey.provider, m.aiKey.action, m.aiKey.destination
	m.clearAIKey()
	m.step = stepForm
	m.setField("aiWatchAction", "configure")
	if msg.err != nil {
		m.setupError = "The service key store could not be updated. Check file permissions and retry."
		return m
	}
	m.aiWatchNotice = "Service key saved for " + p + ". Review the monitor configuration to apply it."
	if op == "key-forget" {
		m.aiWatchNotice = "Service key removed for " + p + "."
	}
	if p == "webhook" {
		m.aiWebhookHost = destination
		m.aiWatchNotice = "Notification hook saved for " + destination + "."
		if op == "key-forget" {
			m.aiWebhookHost = ""
			m.aiWatchNotice = "Notification hook removed."
		}
	}
	return m
}
func (m Model) aiKeyView() string {
	d := m.aiKey
	if d == nil {
		return ""
	}
	title := "Set service API key"
	if d.action == "key-forget" {
		title = "Forget service API key"
	} else if d.exists {
		title = "Replace service API key"
	}
	where := "Provider · " + d.provider
	if d.provider == "webhook" {
		title = "Set notification hook"
		if d.action == "key-forget" {
			title = "Forget notification hook"
		}
		where = "HTTPS notification destination"
		if d.destination != "" {
			where = "Destination · " + d.destination
		}
	}
	lines := []string{m.oneLineHeader(), "", m.accentLine(title), m.bodyLine(where), ""}
	if d.review {
		message := "Save this key in the collector’s private credential file."
		if d.action == "key-forget" {
			message = "Remove this provider key from the collector’s credential file."
		}
		if d.provider == "webhook" {
			message = "Store this HTTPS URL and send generic count and severity notifications to " + d.destination + " after qualifying findings. No event bodies or AI evidence are included."
			if d.action == "key-forget" {
				message = "Remove the saved notification URL and stop sending these alerts to " + d.destination + "."
			}
		}
		for _, line := range wrapLine(message, m.width) {
			lines = append(lines, m.bodyLine(line))
		}
		if d.busy {
			lines = append(lines, m.dimLine("Updating service credentials…"))
			return m.plainPage(lines, "")
		}
		return m.plainPage(lines, m.actionFooter([]hint{{"ctrl+y", "confirm"}, {"esc", "cancel"}}, []hint{{"ctrl+y", "confirm"}, {"esc", "cancel"}}))
	}
	label := "API key (hidden)"
	if d.provider == "webhook" {
		label = "HTTPS URL (hidden, including path and query)"
	}
	input := strings.Repeat("•", min(len(d.key), 24)) + "_"
	if len(d.key) == 0 {
		input = "_ Paste key here"
		if d.provider == "webhook" {
			input = "_ Paste HTTPS URL here"
		}
	}
	lines = append(lines, m.bodyLine(label), styleSelected.Render(m.truncate(selectMarker+input, 0)))
	if m.setupError != "" {
		lines = append(lines, m.warnLine(m.setupError))
	}
	return m.plainPage(lines, m.actionFooter([]hint{{"enter", "review"}, {"esc", "cancel"}, {"ctrl+u", "clear"}}, []hint{{"↵", "review"}, {"esc", "cancel"}}))
}
