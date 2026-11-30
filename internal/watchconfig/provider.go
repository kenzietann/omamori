package watchconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/bits"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/outbound"
)

const localOllama = "http://127.0.0.1:11434"

var errOllama = errors.New("local Ollama is unavailable at 127.0.0.1:11434. Start Ollama and install a local chat model, or pause AI watch")
var errModel = errors.New("no eligible installed local Ollama chat model. Install a local completion model or select one in AI watch; cloud and embedding models are excluded")

func localClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

var modelClient = localClient(4 * time.Second)
var hookClient = localClient(3 * time.Second)

func Resolve(ctx context.Context, path string, expected Settings) (outbound.Provider, string, error) {
	return resolve(ctx, path, expected, localOllama, modelClient, outbound.NewProvider)
}

type providerFactory func(provider, key, model, reasoning string) (outbound.Provider, error)

func resolve(ctx context.Context, path string, s Settings, base string, client *http.Client, factory providerFactory) (outbound.Provider, string, error) {
	current, err := Load(path)
	if err != nil {
		return nil, "", err
	}
	if current != s || !s.Enabled {
		return nil, "", ErrChanged
	}
	model := s.Model
	var key []byte
	if s.Provider == "ollama" {
		local, resolved, err := makeLocal(ctx, base, model, client, generationClient)
		if err != nil {
			return nil, "", err
		}
		return &guarded{provider: local, path: path, expected: s}, resolved, nil
	} else {
		db, err := dbFile(path)
		if err != nil {
			return nil, "", err
		}
		dir, err := openPrivate(db, false)
		if err != nil {
			return nil, "", ErrKey
		}
		k, err := readKey(dir, s.Provider)
		dir.Close()
		if err != nil {
			return nil, "", ErrKey
		}
		key = k.Value
		defer clear(key)
		if k.Revision != s.GrantedKeyRevision {
			return nil, "", ErrConsent
		}
		if k.Revision != s.KeyRevision {
			return nil, "", ErrChanged
		}
	}
	p, err := factory(s.Provider, string(key), model, "")
	if err != nil {
		return nil, "", errors.New("the watch provider could not be configured; check the model and service key")
	}
	return &guarded{provider: p, path: path, expected: s}, model, nil
}

type guarded struct {
	provider outbound.Provider
	path     string
	expected Settings
}

func (p *guarded) Name() string { return p.provider.Name() }
func (p *guarded) NativeRequestCost(req outbound.SafeRequest) (outbound.RequestCost, error) {
	m, ok := p.provider.(outbound.NativeRequestMeter)
	if !ok {
		return outbound.RequestCost{}, outbound.ErrUnmetered
	}
	return m.NativeRequestCost(req)
}
func (p *guarded) Send(ctx context.Context, req outbound.SafeRequest) (outbound.Response, error) {
	s, err := Load(p.path)
	if err != nil || !s.Enabled || s != p.expected {
		return outbound.Response{}, ErrChanged
	}
	body := req.Request()
	if body.MaxOutputTokens < 1 || body.MaxOutputTokens > s.MaxTokens || len(body.Tools) > 0 {
		return outbound.Response{}, errors.New("AI watch request exceeds approved scope")
	}
	return p.provider.Send(ctx, req)
}

type tag struct {
	Name         string   `json:"name"`
	Size         int64    `json:"size"`
	RemoteModel  string   `json:"remote_model"`
	RemoteHost   string   `json:"remote_host"`
	Capabilities []string `json:"capabilities"`
}

func ollamaJSON(ctx context.Context, client *http.Client, base, route string, body []byte, dst any) error {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, base+route, bytes.NewReader(body))
	if err != nil {
		return errOllama
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errOllama
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errOllama
	}
	const max = 2 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil || len(b) > max || json.Unmarshal(b, dst) != nil {
		return errOllama
	}
	return nil
}

func localModel(ctx context.Context, base string, client *http.Client, requested string) (string, error) {
	var list struct {
		Models []tag `json:"models"`
	}
	if err := ollamaJSON(ctx, client, base, "/api/tags", nil, &list); err != nil {
		return "", err
	}
	var candidates []tag
	for _, m := range list.Models {
		id := strings.ToLower(m.Name)
		if !validModel(m.Name) || m.Size <= 0 || m.RemoteHost != "" || m.RemoteModel != "" || strings.HasSuffix(id, ":cloud") || strings.HasSuffix(id, "-cloud") || strings.HasSuffix(id, ":cloud-latest") {
			continue
		}
		if requested != "auto" && requested != m.Name && requested+":latest" != m.Name {
			continue
		}
		if len(m.Capabilities) > 0 && !slices.Contains(m.Capabilities, "completion") {
			continue
		}
		candidates = append(candidates, m)
	}
	slices.SortFunc(candidates, func(a, b tag) int {
		// Prefer smaller weight classes; within one class instruction/chat
		// tags win over base models. Names break ties deterministically.
		ac, bc := bits.Len64(uint64(a.Size)), bits.Len64(uint64(b.Size))
		if ac != bc {
			return ac - bc
		}
		chat := func(name string) bool {
			name = strings.ToLower(name)
			return strings.Contains(name, "instruct") || strings.Contains(name, "chat")
		}
		if chat(a.Name) != chat(b.Name) {
			if chat(a.Name) {
				return -1
			}
			return 1
		}
		if a.Size < b.Size {
			return -1
		}
		if b.Size < a.Size {
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	for _, m := range candidates {
		var details struct {
			RemoteModel  string                     `json:"remote_model"`
			RemoteHost   string                     `json:"remote_host"`
			Capabilities []string                   `json:"capabilities"`
			ModelInfo    map[string]json.RawMessage `json:"model_info"`
		}
		body, _ := json.Marshal(map[string]string{"model": m.Name})
		if err := ollamaJSON(ctx, client, base, "/api/show", body, &details); err != nil {
			return "", err
		}
		if details.RemoteModel == "" && details.RemoteHost == "" && len(details.ModelInfo) > 0 && slices.Contains(details.Capabilities, "completion") {
			return m.Name, nil
		}
	}
	return "", errModel
}
