package watchconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/nativereview"
	"github.com/kenzietann/omamori/internal/outbound"
)

var generationClient = localClient(3 * time.Minute)

type localChat struct {
	endpoint, model    string
	discover, generate *http.Client
}

// LocalOllama uses only a numeric loopback HTTP origin. The daemon always uses
// the standard fixed origin; an isolated local server can validate the same adapter.
func LocalOllama(ctx context.Context, endpoint, requested string) (outbound.Provider, string, error) {
	return makeLocal(ctx, endpoint, requested, modelClient, generationClient)
}

func makeLocal(ctx context.Context, endpoint, requested string, discover, generate *http.Client) (outbound.Provider, string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, "", errOllama
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !ip.IsLoopback() || ip.Zone() != "" || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, "", errors.New("the local model requires a numeric loopback HTTP origin")
	}
	discovery, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	model, err := localModel(discovery, endpoint, discover, requested)
	if err != nil {
		return nil, "", err
	}
	return &localChat{endpoint: endpoint, model: model, discover: discover, generate: generate}, model, nil
}
func (p *localChat) Name() string { return "Ollama (on this computer)" }

func (p *localChat) body(safe outbound.SafeRequest) ([]byte, outbound.RequestCost, error) {
	r := safe.Request()
	if len(r.Tools) > 0 || len(r.NativeFactRefs) == 0 || r.MaxOutputTokens < 1 || r.MaxOutputTokens > 4096 || !nativereview.ValidRefs(r.NativeFactRefs) {
		return nil, outbound.RequestCost{}, outbound.ErrInvalidSetup
	}
	type msg struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	messages := make([]msg, 0, len(r.Messages)+1)
	if r.System != "" {
		messages = append(messages, msg{"system", r.System})
	}
	for _, m := range r.Messages {
		if len(m.ToolCalls) > 0 || m.ToolCallID != "" || m.Role != "user" && m.Role != "assistant" {
			return nil, outbound.RequestCost{}, outbound.ErrInvalidSetup
		}
		messages = append(messages, msg{m.Role, m.Text})
	}
	options := map[string]int{"num_predict": r.MaxOutputTokens, "num_ctx": 16384, "temperature": 0}
	payload := map[string]any{"model": p.model, "messages": messages, "format": nativereview.JSONSchema(r.NativeFactRefs), "think": false, "stream": false, "options": options}
	body, err := json.Marshal(payload)
	if err != nil || len(body) > 128<<10 {
		return nil, outbound.RequestCost{}, outbound.ErrInvalidSetup
	}
	cost, err := outbound.WireCost(len(body), len(messages), r.MaxOutputTokens)
	if err != nil {
		return nil, outbound.RequestCost{}, err
	}
	contextSize := 2048
	for contextSize < 16384 && contextSize < cost.InputReserve+cost.OutputReserve {
		contextSize *= 2
	}
	if options["num_ctx"] != contextSize {
		options["num_ctx"] = contextSize
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, outbound.RequestCost{}, outbound.ErrInvalidSetup
		}
	}
	cost.WireBytes = len(body)
	cost.InputReserve = contextSize
	return body, cost, nil
}

func (p *localChat) NativeRequestCost(safe outbound.SafeRequest) (outbound.RequestCost, error) {
	_, cost, err := p.body(safe)
	return cost, err
}

func (p *localChat) Send(ctx context.Context, safe outbound.SafeRequest) (outbound.Response, error) {
	body, cost, err := p.body(safe)
	if err != nil {
		return outbound.Response{}, err
	}
	// Check the named tag again just before dispatch: an installed custom alias
	// can be changed to point at cloud inference after the initial discovery.
	resolve, stop := context.WithTimeout(ctx, 12*time.Second)
	_, err = localModel(resolve, p.endpoint, p.discover, p.model)
	stop()
	if err != nil {
		return outbound.Response{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return outbound.Response{}, errOllama
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := p.generate.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return outbound.Response{}, ctx.Err()
		}
		return outbound.Response{}, errOllama
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return outbound.Response{}, errors.New("local Ollama rejected the bounded native review; check model compatibility and memory")
	}
	const max = 128 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil || len(data) > max {
		return outbound.Response{}, errors.New("local model response exceeded the native review limit")
	}
	var result struct {
		Done       bool   `json:"done"`
		DoneReason string `json:"done_reason"`
		Model      string `json:"model"`
		Message    struct {
			Role, Content string
			Calls         []json.RawMessage `json:"tool_calls"`
		} `json:"message"`
		Prompt      *int64 `json:"prompt_eval_count"`
		Evaluated   *int64 `json:"eval_count"`
		RemoteHost  string `json:"remote_host"`
		RemoteModel string `json:"remote_model"`
	}
	if json.Unmarshal(data, &result) != nil {
		return outbound.Response{}, errors.New("invalid local model response")
	}
	usage := outbound.MeasuredTokens(result.Prompt, result.Evaluated)
	accounted := outbound.Response{Usage: usage, TokensUsed: usage.Total()}
	if (result.Model != p.model && result.Model+":latest" != p.model && p.model+":latest" != result.Model) || !result.Done || result.DoneReason == "length" || result.RemoteHost != "" || result.RemoteModel != "" || result.Message.Role != "assistant" || len(result.Message.Calls) > 0 || strings.TrimSpace(result.Message.Content) == "" || usage.Known && (usage.Input > cost.InputReserve || usage.Output > cost.OutputReserve) {
		return accounted, errors.New("local model did not complete a bounded, tool-free answer")
	}
	accounted.Text = result.Message.Content
	return accounted, nil
}
