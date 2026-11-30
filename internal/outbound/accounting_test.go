package outbound

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNativeCostMatchesActualProviderWireAndSettledUsage(t *testing.T) {
	for _, info := range Providers() {
		if info.Local {
			continue
		}
		id := info.ID
		t.Run(id, func(t *testing.T) {
			var n, sends int
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				n = len(data)
				sends++
				w.Header().Set("Content-Type", "application/json")
				if id == "anthropic" {
					fmt.Fprint(w, `{"id":"msg","type":"message","role":"assistant","model":"fixture","content":[{"type":"text","text":"{}"}],"stop_reason":"end_turn","usage":{"input_tokens":13,"cache_creation_input_tokens":8,"cache_read_input_tokens":4,"output_tokens":3}}`)
					return
				}
				fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":25,"completion_tokens":3,"total_tokens":28}}`)
			}))
			defer srv.Close()
			p, err := newAt(id, "fixture", "fixture", srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			path := t.TempDir()
			req := Request{System: "Check recorded host observations.", MaxOutputTokens: 384, Messages: []Message{{Role: "user", Text: "escaped \"value\" 日本語\n" + path + " AKIAIOSFODNN7EXAMPLE"}}, NativeFactRefs: []string{"e1.action"}}
			c, err := MeasureNativeRequest(p, req, path)
			if err != nil || sends != 0 || c.WireBytes == 0 || c.InputReserve <= c.WireBytes || c.OutputReserve != 384 {
				t.Fatal(c, err, sends)
			}
			sender, err := New(p, path)
			if err != nil {
				t.Fatal(err)
			}
			sender.Authorize()
			res, err := sender.SendOnce(WithNativeReservation(t.Context(), c), req)
			if err != nil || !res.Usage.Known || res.Usage.Input != 25 || res.Usage.Output != 3 || res.TokensUsed != 28 || c.WireBytes != n || sends != 1 {
				t.Fatal(res, err, c, n, sends)
			}
			req.Messages[0].Text += " a longer guarded message"
			if _, err = sender.SendOnce(WithNativeReservation(t.Context(), c), req); err == nil || sends != 1 {
				t.Fatal("oversized send escaped admission", err, sends)
			}
		})
	}
}
func TestCloudUsagePresenceBoundariesAndRefusal(t *testing.T) {
	for _, tc := range []struct {
		name, id, usage string
		known           bool
		input, output   int
		refuse          bool
	}{
		{"missing", "openai", "", false, 0, 0, false}, {"one counter", "openai", `,"usage":{"prompt_tokens":7}`, false, 7, 0, false}, {"total only", "openai", `,"usage":{"total_tokens":8}`, false, 0, 0, false},
		{"zero is measured", "openai", `,"usage":{"prompt_tokens":0,"completion_tokens":0}`, true, 0, 0, false}, {"negative", "openai", `,"usage":{"prompt_tokens":7,"completion_tokens":-1}`, false, 0, 0, false},
		{"known refusal", "openai", `,"usage":{"prompt_tokens":10,"completion_tokens":1}`, true, 10, 1, true}, {"missing", "anthropic", "", false, 0, 0, false},
		{"one counter", "anthropic", `,"usage":{"input_tokens":8}`, false, 8, 0, false}, {"zero is measured", "anthropic", `,"usage":{"input_tokens":0,"output_tokens":0}`, true, 0, 0, false},
		{"known refusal", "anthropic", `,"usage":{"input_tokens":4,"cache_read_input_tokens":6,"output_tokens":1}`, true, 10, 1, true},
	} {
		t.Run(tc.id+"/"+tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if tc.id == "openai" {
					reason := "stop"
					if tc.refuse {
						reason = "content_filter"
					}
					fmt.Fprintf(w, `{"choices":[{"message":{"content":"fixture"},"finish_reason":%q}]%s}`, reason, tc.usage)
				} else {
					reason := "end_turn"
					if tc.refuse {
						reason = "refusal"
					}
					fmt.Fprintf(w, `{"id":"msg","type":"message","role":"assistant","content":[{"type":"text","text":"fixture"}],"stop_reason":%q%s}`, reason, tc.usage)
				}
			}))
			defer srv.Close()
			p, err := newAt(tc.id, "fixture", "fixture", srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			s, err := New(p, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			s.Authorize()
			got, err := s.SendOnce(context.Background(), Request{Messages: []Message{{Role: "user", Text: "fixture"}}, MaxOutputTokens: 256})
			if (err != nil) != tc.refuse || got.Usage.Known != tc.known || got.Usage.Input != tc.input || got.Usage.Output != tc.output || got.TokensUsed != tc.input+tc.output {
				t.Fatal(got, err)
			}
		})
	}
}

type cancelledMeteredProvider struct{ cancel context.CancelFunc }

func (p cancelledMeteredProvider) Name() string { return "fixture" }
func (p cancelledMeteredProvider) Send(ctx context.Context, _ SafeRequest) (Response, error) {
	p.cancel()
	return Response{Text: "incomplete", Usage: TokenUsage{Input: 3, Output: 1, Known: true}, TokensUsed: 4}, ctx.Err()
}
func TestCancelledRequestPreservesAvailableAccounting(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := cancelledMeteredProvider{cancel}
	s, _ := newTestSender(t, p)
	res, err := s.SendOnce(ctx, Request{Messages: []Message{{Role: "user", Text: "fixture"}}, MaxOutputTokens: 128})
	if err != ErrCancelled || res.Text != "" || !res.Usage.Known || res.Usage.Input != 3 || res.Usage.Output != 1 || res.TokensUsed != 4 {
		t.Fatal(res, err)
	}
}
