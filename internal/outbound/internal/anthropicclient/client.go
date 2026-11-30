package anthropicclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/kenzietann/omamori/internal/outbound/internal/wire"
)

const (
	DefaultBaseURL = "https://api.anthropic.com"
	DefaultModel   = "claude-opus-5-5"

	maxOutputTokens = 16000
	requestTimeout  = 5 * time.Minute
)

var (
	ErrNoKey       = wire.ErrNoKey
	ErrBadConfig   = wire.ErrBadConfig
	ErrBadRequest  = wire.ErrBadRequest
	ErrRetryable   = wire.ErrRetryable
	ErrAuth        = wire.ErrAuth
	ErrRejected    = wire.ErrRejected
	ErrRefused     = wire.ErrRefused
	ErrBadResponse = wire.ErrBadResponse
)

type (
	ToolCall  = wire.ToolCall
	Message   = wire.Message
	Parameter = wire.Parameter
	Tool      = wire.Tool
	Request   = wire.Request
	Response  = wire.Response
)

var (
	nonEmpty       = wire.NonEmpty
	parseArguments = wire.ParseArguments
)

type Client struct {
	api    anthropic.Client
	model  string
	effort anthropic.OutputConfigEffort
}

func (client *Client) SetEffort(effort string) error {
	switch level := anthropic.OutputConfigEffort(effort); level {
	case "":
		client.effort = ""
	case anthropic.OutputConfigEffortLow, anthropic.OutputConfigEffortMedium, anthropic.OutputConfigEffortHigh, anthropic.OutputConfigEffortXhigh, anthropic.OutputConfigEffortMax:
		client.effort = level
	default:
		return ErrBadConfig
	}

	return nil
}

func New(apiKey, model, baseURL string) (*Client, error) {
	return newClient(apiKey, model, baseURL, requestTimeout)
}

func newClient(apiKey, model, baseURL string, timeout time.Duration) (*Client, error) {
	if apiKey == "" {
		return nil, ErrNoKey
	}
	if model == "" {
		model = DefaultModel
	}
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	if !wire.SafeBaseURL(baseURL) {
		return nil, ErrBadConfig
	}

	httpClient := wire.NewHTTPClient(timeout)

	// WithoutEnvironmentDefaults keeps ANTHROPIC_BASE_URL, ANTHROPIC_AUTH_TOKEN, the profile
	// files and ANTHROPIC_CUSTOM_HEADERS from changing where the request goes.
	// Retries are off, because the sender owns them: it cleans the request again and counts each one.
	api := anthropic.NewClient(
		option.WithoutEnvironmentDefaults(),
		option.WithAPIKey(apiKey),
		option.WithBaseURL(baseURL),
		option.WithMaxRetries(0),
		option.WithHTTPClient(httpClient),
	)

	return &Client{api: api, model: model}, nil
}

// String and GoString keep the key out of a log line, because they are what fmt uses.
func (client *Client) String() string   { return "anthropicclient.Client{model: " + client.model + "}" }
func (client *Client) GoString() string { return client.String() }

func (client *Client) params(request Request) (anthropic.MessageNewParams, error) {
	params, err := buildParams(client.model, request)
	if err != nil {
		return params, err
	}
	if client.effort != "" {
		params.OutputConfig.Effort = client.effort
	}
	return params, nil
}

func (client *Client) RequestBytes(request Request) (int, error) {
	params, err := client.params(request)
	if err != nil {
		return 0, err
	}
	b, err := json.Marshal(params)
	return len(b), err
}

func (client *Client) Send(ctx context.Context, request Request) (Response, error) {
	params, err := client.params(request)
	if err != nil {
		return Response{}, err
	}

	message, err := client.api.Messages.New(ctx, params)
	if err != nil {
		return Response{}, classify(err)
	}

	return parseResponse(message)
}

func classify(err error) error {
	var apiError *anthropic.Error
	if errors.As(err, &apiError) {
		if status := wire.StatusError(apiError.StatusCode); status != wire.ErrRejected {
			return status
		}

		return &wire.Rejection{Status: apiError.StatusCode}
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}

	return ErrRetryable
}

func buildParams(model string, request Request) (anthropic.MessageNewParams, error) {
	messages, err := buildMessages(request.Messages)
	if err != nil {
		return anthropic.MessageNewParams{}, err
	}

	limit, err := request.OutputLimit(maxOutputTokens)
	if err != nil {
		return anthropic.MessageNewParams{}, err
	}
	params := anthropic.MessageNewParams{
		Model:     anthropic.Model(model),
		MaxTokens: int64(limit),
		Messages:  messages,
		Tools:     buildTools(request.Tools),
		// Thinking is always on for this model, so only the effort is set, and it is set on purpose
		// because the default changed between models.
		OutputConfig: anthropic.OutputConfigParam{Effort: anthropic.OutputConfigEffortMedium},
		CacheControl: anthropic.NewCacheControlEphemeralParam(),
	}
	if request.System != "" {
		params.System = []anthropic.TextBlockParam{{Text: request.System}}
	}

	return params, nil
}

func buildMessages(messages []Message) ([]anthropic.MessageParam, error) {
	var built []anthropic.MessageParam

	for index := 0; index < len(messages); {
		switch message := messages[index]; message.Role {
		case "user":
			built = append(built, anthropic.NewUserMessage(anthropic.NewTextBlock(nonEmpty(message.Text))))
			index++
		case "assistant":
			var blocks []anthropic.ContentBlockParamUnion
			if message.Text != "" {
				blocks = append(blocks, anthropic.NewTextBlock(message.Text))
			}
			for _, call := range message.ToolCalls {
				if call.ID == "" {
					return nil, ErrBadRequest
				}
				blocks = append(blocks, anthropic.NewToolUseBlock(call.ID, stringsToAny(call.Arguments), call.Name))
			}
			if len(blocks) > 0 {
				built = append(built, anthropic.NewAssistantMessage(blocks...))
			}
			index++
		case "tool":
			var results, notes []anthropic.ContentBlockParamUnion
			for ; index < len(messages) && messages[index].Role == "tool"; index++ {
				if messages[index].ToolCallID != "" {
					results = append(results, anthropic.NewToolResultBlock(messages[index].ToolCallID, nonEmpty(messages[index].Text), false))
				} else {
					notes = append(notes, anthropic.NewTextBlock(nonEmpty(messages[index].Text)))
				}
			}
			built = append(built, anthropic.NewUserMessage(append(results, notes...)...))
		default:
			return nil, ErrBadRequest
		}
	}

	return built, nil
}

func stringsToAny(arguments map[string]string) map[string]any {
	converted := make(map[string]any, len(arguments))
	for name, value := range arguments {
		converted[name] = value
	}

	return converted
}

func buildTools(tools []Tool) []anthropic.ToolUnionParam {
	var built []anthropic.ToolUnionParam

	for _, tool := range tools {
		properties := make(map[string]any, len(tool.Parameters))
		var required []string
		for _, parameter := range tool.Parameters {
			properties[parameter.Name] = map[string]any{"type": "string", "description": parameter.Description}
			if parameter.Required {
				required = append(required, parameter.Name)
			}
		}

		param := anthropic.ToolParam{
			Name:        tool.Name,
			Description: anthropic.String(tool.Description),
			Strict:      anthropic.Bool(true),
			InputSchema: anthropic.ToolInputSchemaParam{
				Properties:  properties,
				Required:    required,
				ExtraFields: map[string]any{"additionalProperties": false},
			},
		}
		built = append(built, anthropic.ToolUnionParam{OfTool: &param})
	}

	return built
}

func parseResponse(message *anthropic.Message) (Response, error) {
	var input, output *int64
	if message.Usage.JSON.InputTokens.Valid() {
		input = &message.Usage.InputTokens
	}
	if message.Usage.JSON.OutputTokens.Valid() {
		output = &message.Usage.OutputTokens
	}
	u := wire.Measured(input, output, message.Usage.CacheCreationInputTokens, message.Usage.CacheReadInputTokens)
	response := Response{Usage: u, TokensUsed: u.Total()}
	switch message.StopReason {
	case anthropic.StopReasonRefusal:
		return response, ErrRefused
	case anthropic.StopReasonModelContextWindowExceeded:
		return response, ErrRejected
	}

	var texts []string

	for _, block := range message.Content {
		switch variant := block.AsAny().(type) {
		case anthropic.TextBlock:
			texts = append(texts, variant.Text)
		case anthropic.ToolUseBlock:
			response.ToolCalls = append(response.ToolCalls, ToolCall{ID: variant.ID, Name: variant.Name, Arguments: parseArguments(variant.JSON.Input.Raw())})
		}
	}

	if message.StopReason == anthropic.StopReasonMaxTokens && len(response.ToolCalls) > 0 {
		return Response{Usage: u, TokensUsed: u.Total()}, ErrBadResponse
	}

	response.Text = strings.Join(texts, "\n\n")

	return response, nil
}

func ListModels(ctx context.Context, apiKey, baseURL string, timeout time.Duration) ([]string, error) {
	if apiKey == "" {
		return nil, ErrNoKey
	}
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	if !wire.SafeBaseURL(baseURL) {
		return nil, ErrBadConfig
	}

	api := anthropic.NewClient(
		option.WithoutEnvironmentDefaults(),
		option.WithAPIKey(apiKey),
		option.WithBaseURL(baseURL),
		option.WithMaxRetries(0),
		option.WithHTTPClient(wire.NewHTTPClient(timeout)),
	)

	page, err := api.Models.List(ctx, anthropic.ModelListParams{})
	if err != nil {
		return nil, classify(err)
	}

	ids := make([]string, 0, len(page.Data))
	for _, entry := range page.Data {
		ids = append(ids, entry.ID)
	}

	return wire.CleanModelIDs(ids), nil
}
