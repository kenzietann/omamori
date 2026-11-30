package watchconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kenzietann/omamori/internal/outbound"
)

func TestAutoChoosesInstalledLocalChatAndNeverPulls(t *testing.T) {
	db := fixture(t)
	var shown []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			if r.Method != http.MethodGet {
				t.Error(r.Method)
			}
			json.NewEncoder(w).Encode(map[string]any{"models": []tag{{Name: "big-instruct", Size: 1000000}, {Name: "nomic-embed", Size: 8, Capabilities: []string{"embedding"}}, {Name: "gpt-oss:cloud", Size: 1}, {Name: "cloud-alias", Size: 1, RemoteHost: "https://example.test"}, {Name: "second-remote-alias", Size: 4}, {Name: "small-instruct", Size: 16}, {Name: "local-base", Size: 22}}})
		case "/api/show":
			var payload map[string]string
			json.NewDecoder(r.Body).Decode(&payload)
			model := payload["model"]
			shown = append(shown, model)
			if model == "second-remote-alias" {
				w.Write([]byte(`{"remote_model":"remote","capabilities":["completion"],"model_info":{"general.architecture":"llama"}}`))
				return
			}
			w.Write([]byte(`{"capabilities":["completion"],"model_info":{"general.architecture":"llama"}}`))
		default:
			t.Errorf("unexpected model pull or evidence transfer: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	p, model, err := resolve(t.Context(), db, Default(), server.URL, server.Client(), func(id, key, model, reason string) (outbound.Provider, error) {
		if id != "ollama" || model != "small-instruct" || key != "" {
			t.Fatal(id, model)
		}
		return &fakeProvider{}, nil
	})
	if err != nil || model != "small-instruct" || p == nil || strings.Join(shown, ",") != "second-remote-alias,small-instruct" {
		t.Fatal(shown, model, err)
	}
}
func TestMissingOrNonlocalModelFailsClosed(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"models":[{"name":"cloud","size":15,"remote_model":"large"}]}`))
	}))
	defer s.Close()
	if _, err := localModel(t.Context(), s.URL, s.Client(), "auto"); !errors.Is(err, errModel) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := localModel(ctx, s.URL, s.Client(), "auto"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestNativeLocalChatWireAndChangedAlias(t *testing.T) {
	var calls, shows int
	remote := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			w.Write([]byte(`{"models":[{"name":"small:latest","size":16000}]}`))
		case "/api/show":
			shows++
			if remote {
				w.Write([]byte(`{"remote_host":"https://upstream.example","model_info":{"general.architecture":"test"},"capabilities":["completion"]}`))
			} else {
				w.Write([]byte(`{"model_info":{"general.architecture":"test"},"capabilities":["completion"]}`))
			}
		case "/api/chat":
			var b struct {
				Model  string
				Format struct {
					Type       string
					Additional bool `json:"additionalProperties"`
					Properties map[string]json.RawMessage
				}
				Think, Stream *bool
				Tools         []any
				Messages      []struct{ Role, Content string }
				Options       map[string]int
			}
			if r.Header.Get("Authorization") != "" || json.NewDecoder(r.Body).Decode(&b) != nil || b.Model != "small:latest" || b.Think == nil || *b.Think || b.Stream == nil || *b.Stream || b.Options["num_predict"] != 256 || b.Options["num_ctx"] != 2048 || b.Options["temperature"] != 0 || b.Format.Type != "object" || b.Format.Additional || !strings.Contains(string(b.Format.Properties["findings"]), "e1.action") || len(b.Tools) != 0 || len(b.Messages) != 2 {
				t.Errorf("invalid wire request %+v", b)
			}
			if strings.Contains(b.Messages[1].Content, "AKIAIOSFODNN7EXAMPLE") {
				t.Error("outbound guard did not sanitize user input")
			}
			calls++
			w.Write([]byte(`{"model":"small:latest","done":true,"done_reason":"stop","prompt_eval_count":8,"eval_count":5,"message":{"role":"assistant","thinking":"private internal text","content":"{\"findings\":[]}"}}`))
		default:
			t.Errorf("unexpected URL %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	p, name, err := LocalOllama(t.Context(), server.URL, "small")
	if err != nil || name != "small:latest" {
		t.Fatal(name, err)
	}
	send, err := outbound.New(p, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	send.Authorize()
	request := outbound.Request{System: "Classify the fixture.", Messages: []outbound.Message{{Role: "user", Text: "fixture AKIAIOSFODNN7EXAMPLE"}}, NativeFactRefs: []string{"e1.action"}, MaxOutputTokens: 256}
	res, err := send.Send(t.Context(), request)
	if err != nil || res.Text != `{"findings":[]}` || res.TokensUsed != 13 || calls != 1 || shows != 2 {
		t.Fatal(res, err, calls, shows)
	}
	remote = true
	if _, err := send.Send(t.Context(), request); err == nil || calls != 1 {
		t.Fatal("changed local alias sent evidence", calls, err)
	}
	for _, bad := range []string{"http://example.test", "http://localhost:11434", "http://127.0.0.1:11434/path", "https://127.0.0.1", "http://foo@127.0.0.1:11434"} {
		if _, _, err := LocalOllama(t.Context(), bad, "auto"); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestLocalDiscoveryNeverFollowsRedirect(t *testing.T) {
	var calls int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(200) }))
	defer other.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 307) }))
	defer redirect.Close()
	if _, _, err := LocalOllama(t.Context(), redirect.URL, "auto"); err == nil || calls != 0 {
		t.Fatal("redirect followed", err, calls)
	}
}

func TestNativeMeterIncludesSchemaAndMatchesOllamaWire(t *testing.T) {
	var size, ctxSize int
	usage := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			fmt.Fprint(w, `{"models":[{"name":"fixture:latest","size":128}]}`)
		case "/api/show":
			fmt.Fprint(w, `{"model_info":{"general.architecture":"fixture"},"capabilities":["completion"]}`)
		case "/api/chat":
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			size = len(data)
			var body struct {
				Options struct {
					Context int `json:"num_ctx"`
				}
			}
			json.Unmarshal(data, &body)
			ctxSize = body.Options.Context
			fmt.Fprintf(w, `{"model":"fixture:latest","done":true,"done_reason":"stop","message":{"role":"assistant","content":"{}"}%s}`, usage)
		}
	}))
	defer srv.Close()
	p, _, err := LocalOllama(t.Context(), srv.URL, "auto")
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir()
	r := outbound.Request{NativeFactRefs: []string{"e1.action"}, Messages: []outbound.Message{{Role: "user", Text: "fixture"}}, MaxOutputTokens: 384}
	first, err := outbound.MeasureNativeRequest(p, r, path)
	if err != nil {
		t.Fatal(err)
	}
	r.NativeFactRefs = append(r.NativeFactRefs, "e1.process", "e1.message")
	meter, err := outbound.MeasureNativeRequest(p, r, path)
	if err != nil || meter.WireBytes <= first.WireBytes || meter.OutputReserve != 384 || size != 0 {
		t.Fatal(meter, first, size, err)
	}
	sender, _ := outbound.New(p, path)
	sender.Authorize()
	for _, tc := range []struct {
		s     string
		known bool
	}{{"", false}, {`,"prompt_eval_count":25`, false}, {`,"prompt_eval_count":25,"eval_count":2`, true}} {
		usage = tc.s
		res, err := sender.SendOnce(outbound.WithNativeReservation(t.Context(), meter), r)
		if err != nil || meter.WireBytes != size || meter.InputReserve != ctxSize || res.Usage.Known != tc.known {
			t.Fatal(meter, size, ctxSize, res, err)
		}
	}
}
