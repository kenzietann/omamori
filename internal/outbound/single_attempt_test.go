package outbound

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
)

func TestOneAttemptEnforcesOutputCapOnProductionAdapters(t *testing.T) {
	for _, tc := range []struct{ id, field string }{{"anthropic", "max_tokens"}, {"ollama", "max_tokens"}, {"openai", "max_completion_tokens"}} {
		t.Run(tc.id, func(t *testing.T) {
			server := newAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if tc.id == "anthropic" {
					okAnswer(`{"type":"text","text":"ok"}`, "end_turn")(w, r)
					return
				}
				fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
			})
			p, err := newAt(tc.id, "fixture-key", "fixture-model", server.URL)
			if err != nil {
				t.Fatal(err)
			}
			s, err := New(p, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			req := Request{MaxOutputTokens: 731, Messages: []Message{{Role: "user", Text: "Fixture"}}}
			if _, err := s.SendOnce(t.Context(), req); err != ErrNotAuthorized {
				t.Fatal(err)
			}
			s.Authorize()
			if _, err := s.SendOnce(t.Context(), req); err != nil {
				t.Fatal(err)
			}
			seen := server.requestBodies()
			if len(seen) != 1 {
				t.Fatalf("%d requests", len(seen))
			}
			var body map[string]any
			if json.Unmarshal([]byte(seen[0]), &body) != nil || body[tc.field] != float64(731) {
				t.Fatal("adapter did not enforce output cap")
			}
		})
	}
}
func TestBoundedAttemptDoesNotRetryReasoningRejection(t *testing.T) {
	server := newAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		fmt.Fprint(w, `{"error":{"type":"invalid_request_error","param":"reasoning_effort","message":"fixture rejection"}}`)
	})
	p, err := newAt("openai", "fixture", "fixture", server.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(p, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.Authorize()
	_, err = s.SendOnce(context.Background(), Request{Messages: []Message{{Role: "user", Text: "Example"}}, MaxOutputTokens: 512})
	if err == nil || len(server.requestBodies()) != 1 || s.Attempts() != 1 {
		t.Fatal(err, s.Attempts(), len(server.requestBodies()))
	}
}

func TestOutputGrammarOnlyAdvertisesSyntheticAllowlistedRefs(t *testing.T) {
	req := Request{Messages: []Message{{Role: "user", Text: "fixture"}}, NativeFactRefs: []string{"e1.user", "e2.command"}}
	p, err := PreviewRequest(t.TempDir(), req)
	if err != nil || len(p.NativeFactRefs) != 2 {
		t.Fatal(p, err)
	}
	for _, bad := range [][]string{{"e33.user"}, {"e1.user", "e1.user"}, {"e1.AKIAIOSFODNN7EXAMPLE"}, {"real-host.message"}, {"e1.message\nmore"}} {
		req.NativeFactRefs = bad
		if _, err := PreviewRequest(t.TempDir(), req); err != ErrInvalidRequest {
			t.Fatal(err)
		}
	}
}
