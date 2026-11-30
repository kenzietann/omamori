package watchconfig

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/outbound"
)

func fixture(t *testing.T) string { t.Helper(); return filepath.Join(t.TempDir(), "host.db") }

func TestDefaultLocalAndPrivateCloudLifecycle(t *testing.T) {
	db := fixture(t)
	s, err := Load(db)
	if err != nil || s != Default() || !s.Enabled || s.Provider != "ollama" || s.Model != "auto" || !s.Desktop {
		t.Fatal(s, err)
	}
	if _, err := os.Lstat(db + ".ai-watch"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reading defaults wrote files")
	}
	s.Provider, s.Model = "openai", "test-model"
	if err := Save(db, s); !errors.Is(err, ErrConsent) {
		t.Fatal(err)
	}
	if err := ConfirmRemote(db, s); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
	const secret = "synthetic-service-secret"
	if err := SetKey(db, s.Provider, []byte(secret)); err != nil {
		t.Fatal(err)
	}
	before := time.Now().UTC()
	if err := ConfirmRemote(db, s); err != nil {
		t.Fatal(err)
	}
	active, err := Load(db)
	if err != nil || active.KeyRevision == "" || active.GrantedKeyRevision != active.KeyRevision || active.RemoteSince.Before(before) || active.RemoteConsent == "" {
		t.Fatal(active, err)
	}
	keyInfo, _ := os.Lstat(filepath.Join(db+".ai-watch", "openai.key"))
	dirInfo, _ := os.Lstat(db + ".ai-watch")
	if keyInfo.Mode().Perm() != 0600 || dirInfo.Mode().Perm() != 0700 {
		t.Fatal(keyInfo.Mode(), dirInfo.Mode())
	}
	data, err := os.ReadFile(filepath.Join(db+".ai-watch", policyFile))
	if err != nil || strings.Contains(string(data), secret) {
		t.Fatal("settings contains secret or failed to read")
	}
	// Simulate a second process changing its settings.
	paused := active
	paused.Enabled = false
	if err := Save(db, paused); err != nil {
		t.Fatal(err)
	}
	if err := Save(db, paused); !errors.Is(err, ErrChanged) {
		t.Fatal("stale write accepted", err)
	}
	off, err := Load(db)
	if err != nil || off.Enabled || off.RemoteConsent != "" || !off.RemoteSince.IsZero() {
		t.Fatal(off, err)
	}
	off.Enabled = true
	if err := Save(db, off); !errors.Is(err, ErrConsent) {
		t.Fatal("resume without new grant", err)
	}
	if err := ConfirmRemote(db, off); err != nil {
		t.Fatal(err)
	}
	current, _ := Load(db)
	if !current.RemoteSince.After(active.RemoteSince) {
		t.Fatal("resume reused an old fence")
	}
	if err := ForgetKey(db, "openai"); err != nil {
		t.Fatal(err)
	}
	current, err = Load(db)
	if err != nil || current.KeyRevision != "" || HasKey(db, "openai") {
		t.Fatal(current, err)
	}
	if _, _, err := Resolve(t.Context(), db, current); !errors.Is(err, ErrKey) {
		t.Fatal("forgotten key resolved", err)
	}
}

type fakeProvider struct{ calls int }

func (p *fakeProvider) Name() string { return "fixture" }
func (p *fakeProvider) Send(context.Context, outbound.SafeRequest) (outbound.Response, error) {
	p.calls++
	return outbound.Response{}, nil
}

func TestGuardedProviderRejectsRotationPauseAndScopeChanges(t *testing.T) {
	db := fixture(t)
	s := Default()
	s.Provider = "openai"
	s.Model = "fixture"
	if err := SetKey(db, s.Provider, []byte("fixture1")); err != nil {
		t.Fatal(err)
	}
	if err := ConfirmRemote(db, s); err != nil {
		t.Fatal(err)
	}
	s, _ = Load(db)
	raw := &fakeProvider{}
	p, _, err := resolve(t.Context(), db, s, "", nil, func(id, key, model, reason string) (outbound.Provider, error) {
		if key != "fixture1" {
			t.Fatal("bad fixture key")
		}
		return raw, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sender, err := outbound.New(p, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sender.Authorize()
	msg := outbound.Request{MaxOutputTokens: s.MaxTokens, Messages: []outbound.Message{{Role: "user", Text: "fixture"}}}
	if _, err := sender.Send(t.Context(), msg); err != nil || raw.calls != 1 {
		t.Fatal(err, raw.calls)
	}
	msg.MaxOutputTokens++
	if _, err := sender.Send(t.Context(), msg); err == nil || raw.calls != 1 {
		t.Fatal("budget escaped", err, raw.calls)
	}
	if err := SetKey(db, s.Provider, []byte("fixture2")); err != nil {
		t.Fatal(err)
	}
	msg.MaxOutputTokens = s.MaxTokens
	if _, err := sender.Send(t.Context(), msg); err == nil || raw.calls != 1 {
		t.Fatal("stale provider sent", err, raw.calls)
	}
	now, _ := Load(db)
	if _, _, err := Resolve(t.Context(), db, now); !errors.Is(err, ErrConsent) {
		t.Fatal("new key inherited cloud authorization", err)
	}
	// An edited remote scope cannot borrow the prior grant even if the file is copied.
	d := filepath.Join(db+".ai-watch", policyFile)
	blob, _ := os.ReadFile(d)
	var doc Settings
	json.Unmarshal(blob, &doc)
	doc.Model = "different"
	blob, _ = json.Marshal(doc)
	os.WriteFile(d, blob, 0600)
	if _, err := Load(db); !errors.Is(err, ErrConsent) {
		t.Fatal(err)
	}
	edit, err := Editable(db)
	if err != nil || edit.Enabled {
		t.Fatal(edit, err)
	}
	edit.Provider = "ollama"
	edit.Model = "auto"
	edit.Enabled = true
	if err := Save(db, edit); err != nil {
		t.Fatal("owner could not repair a stale cloud grant", err)
	}
}

func TestRefusesSymlinksAndLoosePermissions(t *testing.T) {
	db := fixture(t)
	other := t.TempDir()
	if err := os.Symlink(other, db+".ai-watch"); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(db); !errors.Is(err, ErrPrivate) {
		t.Fatal(err)
	}
	if err := SetKey(db, "openai", []byte("fixture")); !errors.Is(err, ErrPrivate) {
		t.Fatal(err)
	}
	if names, _ := os.ReadDir(other); len(names) != 0 {
		t.Fatal("symlink target changed")
	}
	os.Remove(db + ".ai-watch")
	if err := SetKey(db, "openai", []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(db+".ai-watch", "openai.key")
	os.Chmod(key, 0644)
	if HasKey(db, "openai") {
		t.Fatal("accepted world-readable service key")
	}
	os.Remove(key)
	os.Symlink(filepath.Join(other, "missing"), key)
	if HasKey(db, "openai") {
		t.Fatal("followed symlink credential")
	}
	if err := ForgetKey(db, "openai"); err != nil {
		t.Fatal(err)
	}
	if err := SetKey(db, "../escape", []byte("fixture")); err == nil {
		t.Fatal("invalid provider accepted")
	}
}

func TestGrantDoesNotTravelWithCopiedStoreAndCanBeReplaced(t *testing.T) {
	db := fixture(t)
	s := Default()
	s.Provider, s.Model = "openai", "fixture"
	if err := SetKey(db, "openai", []byte("fixture-key")); err != nil {
		t.Fatal(err)
	}
	if err := ConfirmRemote(db, s); err != nil {
		t.Fatal(err)
	}
	target := fixture(t)
	if err := os.Rename(db+".ai-watch", target+".ai-watch"); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(target); !errors.Is(err, ErrConsent) {
		t.Fatal("copied cloud grant accepted", err)
	}
	edit, err := Editable(target)
	if err != nil || edit.Enabled {
		t.Fatal(edit, err)
	}
	edit.Enabled = true
	if err := ConfirmRemote(target, edit); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(target); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(target+".ai-watch", policyFile)
	if err := os.WriteFile(policy, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(target); !errors.Is(err, ErrPolicy) {
		t.Fatal("invalid file used", err)
	}
	edit, err = Editable(target)
	if err != nil || edit.Provider != "ollama" || edit.Enabled {
		t.Fatal(edit, err)
	}
	if err := Save(target, edit); err != nil {
		t.Fatal("explicit pause did not repair owner-written settings", err)
	}
}

func TestCredentialCannotBeSilentlyRelabelledForAnotherProvider(t *testing.T) {
	db := fixture(t)
	if err := SetKey(db, "openai", []byte("fixture-key")); err != nil {
		t.Fatal(err)
	}
	dir := db + ".ai-watch"
	if err := os.Rename(filepath.Join(dir, "openai.key"), filepath.Join(dir, "anthropic.key")); err != nil {
		t.Fatal(err)
	}
	if HasKey(db, "anthropic") {
		t.Fatal("credential relabelled as an unrelated provider")
	}
	s := Default()
	s.Provider = "anthropic"
	s.Model = "fixture"
	if err := ConfirmRemote(db, s); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
}

func TestResumeSincePersistsOnlyOnSuccessfulEnableTransition(t *testing.T) {
	for _, provider := range []string{"ollama", "openai"} {
		t.Run(provider, func(t *testing.T) {
			db := fixture(t)
			s := Default()
			s.Provider = provider
			s.Model = "fixture"
			save := Save
			if provider != "ollama" {
				if err := SetKey(db, provider, []byte("fixture-key")); err != nil {
					t.Fatal(err)
				}
				save = ConfirmRemote
			}
			// Configuring an already enabled watcher has no pause boundary.
			s.ResumeSince = time.Unix(1, 0).UTC()
			if err := save(db, s); err != nil {
				t.Fatal(err)
			}
			s, err := Load(db)
			if err != nil || !s.ResumeSince.IsZero() {
				t.Fatal(s, err)
			}
			s.Enabled = false
			if err := Save(db, s); err != nil {
				t.Fatal(err)
			}
			s, err = Load(db)
			if err != nil || s.Enabled || !s.ResumeSince.IsZero() {
				t.Fatal(s, err)
			}
			s.Enabled = true
			if provider != "ollama" {
				if err := Save(db, s); !errors.Is(err, ErrConsent) {
					t.Fatal("unapproved resume", err)
				}
				off, err := Load(db)
				if err != nil || off.Enabled || !off.ResumeSince.IsZero() {
					t.Fatal("failed resume moved deadline", off, err)
				}
			}
			began := time.Now().UTC()
			if err := save(db, s); err != nil {
				t.Fatal(err)
			}
			s, err = Load(db)
			if err != nil || s.ResumeSince.Before(began) || s.ResumeSince.After(time.Now().UTC()) {
				t.Fatal(s, err)
			}
			cutoff := s.ResumeSince
			if provider != "ollama" && !s.RemoteSince.Equal(cutoff) {
				t.Fatal("cloud resume grant and pause boundaries diverged")
			}
			// Another client editing an unrelated setting cannot replace the cutoff.
			s.MaxPerHour++
			s.ResumeSince = time.Now().Add(24 * time.Hour)
			if err := save(db, s); err != nil {
				t.Fatal(err)
			}
			s, err = Load(db)
			if err != nil || !s.ResumeSince.Equal(cutoff) {
				t.Fatal("ordinary edit changed cutoff", s, err)
			}
			s.Enabled = false
			s.ResumeSince = time.Time{}
			if err := Save(db, s); err != nil {
				t.Fatal(err)
			}
			s, err = Load(db)
			if err != nil || !s.ResumeSince.Equal(cutoff) {
				t.Fatal("pause lost previous cutoff", s, err)
			}
		})
	}
}

func TestLegacyPauseAndCloudScopeMigrateWithoutNewAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name, provider string
		enabled        bool
		wantDaily      int
	}{
		{"paused local", "ollama", false, LocalDailyDefault},
		{"native cloud", "openai", true, CloudDailyDefault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := dbFile(fixture(t))
			if err != nil {
				t.Fatal(err)
			}
			legacy := Default()
			legacy.Enabled, legacy.Provider, legacy.Model = tc.enabled, tc.provider, "fixture-model"
			legacy.Revision, legacy.MaxPerHour, legacy.MaxTokens = 7, 21, 700
			if tc.provider != "ollama" {
				if err := SetKey(db, tc.provider, []byte("fixture-key")); err != nil {
					t.Fatal(err)
				}
				legacy.GrantedKeyRevision, err = KeyRevision(db, tc.provider)
				if err != nil {
					t.Fatal(err)
				}
				legacy.RemoteSince = time.Now().Add(-time.Hour).UTC()
				legacy.RemoteConsent = consentHash(legacyScope, db, legacy)
			}
			r, err := openPrivate(db, true)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			encoded, err := json.Marshal(legacy)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]json.RawMessage
			if err := json.Unmarshal(encoded, &doc); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"workflow_scope", "workflow_since", "max_tokens_per_day"} {
				delete(doc, key)
			}
			write := func() {
				t.Helper()
				encoded, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				if err := atomicWrite(r, policyFile, encoded); err != nil {
					t.Fatal(err)
				}
			}
			write()
			s, err := Load(db)
			if err != nil || s.Enabled != tc.enabled || s.WorkflowScope != NativeOnly || s.MaxTokensPerDay != tc.wantDaily || s.MaxTokens != 700 || s.MaxPerHour != 21 || s.RemoteConsent != legacy.RemoteConsent {
				t.Fatal(s, err)
			}
			if tc.provider == "ollama" {
				return
			}

			// A legacy authorization may not be replayed with a larger scope or day limit.
			doc["workflow_scope"] = json.RawMessage(`"native+sensors"`)
			doc["max_tokens_per_day"] = json.RawMessage(`48000`)
			write()
			if _, err := Load(db); !errors.Is(err, ErrConsent) {
				t.Fatal(err)
			}
			delete(doc, "workflow_scope")
			delete(doc, "max_tokens_per_day")
			write()
			s.WorkflowScope = NativeInvestigations
			s.MaxTokensPerDay = 10000
			if err := Save(db, s); !errors.Is(err, ErrConsent) {
				t.Fatal(err)
			}
			before := time.Now().UTC()
			if err := ConfirmRemote(db, s); err != nil {
				t.Fatal(err)
			}
			s, err = Load(db)
			if err != nil || s.RemoteConsent == legacy.RemoteConsent || s.WorkflowSince.Before(before) || s.RemoteSince.Before(before) || s.WorkflowScope != NativeInvestigations || s.MaxTokensPerDay != 10000 {
				t.Fatal(s, err)
			}
		})
	}
}
