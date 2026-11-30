package tui

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDownloadShowsMeasuredBytesAndCancellation(t *testing.T) {
	model := Model{screen: runScreen, running: true, progress: progress{download: true}, width: 72}
	for _, test := range []struct{ msg, want, absent string }{
		{"", "Connecting", "0%"},
		{DownloadStep(1536, -1), "1.5 KiB received", "%"},
		{DownloadStep(1024, 2048), "50% [██████░░░░░░]  1.0 KiB / 2.0 KiB", "Budget"},
	} {
		if test.msg != "" {
			next, _ := model.Update(stepMsg{run: model.runID, text: test.msg})
			model = next.(Model)
		}
		view := model.View()
		if !strings.Contains(view, test.want) || strings.Contains(view, test.absent) || !strings.Contains(view, "esc: cancel") || len(model.steps) > 0 || model.Printed() != "" {
			t.Errorf("view %q steps %v", view, model.steps)
		}
	}
	model.cancelling = true
	if view := model.View(); !strings.Contains(view, "Cancelling") || strings.Contains(view, "Downloading") {
		t.Errorf("cancel view: %s", view)
	}
	if got := model.resultsText(doneMsg{err: context.Canceled}); !strings.Contains(got, "cancelled") {
		t.Errorf("result: %s", got)
	}
}

func TestRunErrorPreservesPartialEvidence(t *testing.T) {
	msg := doneMsg{result: Result{SavedTo: "/reports", Report: "Retained evidence."}, err: errors.New("database unavailable")}
	got := (Model{}).resultsText(msg)
	for _, want := range []string{"incomplete", "/reports", "Retained evidence.", "database unavailable"} {
		if !strings.Contains(got, want) {
			t.Errorf("wanted %q in %q", want, got)
		}
	}
}

type heldModelList struct {
	*fakeBackend
	entered chan struct{}
}

func (b *heldModelList) Models(ctx context.Context, _, _ string) ([]string, error) {
	close(b.entered)
	select {
	case <-ctx.Done():
		return []string{"late"}, nil
	case <-time.After(time.Second):
		return nil, errors.New("model lookup was not cancelled")
	}
}

func TestLeavingModelLookupCancelsRequestAndSkipsKeySave(t *testing.T) {
	for _, key := range []string{"esc", "q", "ctrl+c"} {
		t.Run(key, func(t *testing.T) {
			b := &heldModelList{fakeBackend: &fakeBackend{choices: []Choice{{ID: "openai", Name: "OpenAI"}}, canSaveKeys: true}, entered: make(chan struct{})}
			m := New("/project", b, Defaults{})
			m.choices = b.choices
			m.keyInput = []rune("test-key")
			m, cmd := m.loadModels()
			done := make(chan modelsMsg, 1)
			go func() { done <- cmd().(modelsMsg) }()
			<-b.entered
			m, _ = press(t, m, key)
			msg := <-done
			if len(msg.models) == 0 || len(b.savedKeys) != 0 || m.modelsLoading {
				t.Errorf("lookup=%+v, saved keys=%d, loading=%t", msg, len(b.savedKeys), m.modelsLoading)
			}
		})
	}
}
