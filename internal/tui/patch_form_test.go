package tui

import (
	tea "github.com/charmbracelet/bubbletea"
	"testing"
)

func TestPatchFormTracksWithoutAFollowupAndVerifiesWithRunID(t *testing.T) {
	model := openForm(t, &fakeBackend{runner: finishedRunner("ok", true)}, Defaults{}, TaskPatch)
	has := func(key string) bool {
		for _, field := range model.formFields() {
			if field.key == key {
				return true
			}
		}
		return false
	}
	if !has("patchOwner") || has("patchFollowup") || model.patchOptions().Mode != "track" {
		t.Fatal(model.formFields())
	}
	model = pressType(t, model, tea.KeyRight)
	if has("patchOwner") || !has("patchTracking") || !has("patchFollowup") || model.patchOptions().Mode != "verify" {
		t.Fatal(model.formFields())
	}
}
