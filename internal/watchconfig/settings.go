// Package watchconfig owns the continuous AI monitor's per-store policy. The
// foreground analyst's provider choices and keys do not authorize daemon egress.
package watchconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kenzietann/omamori/internal/outbound"
	"github.com/kenzietann/omamori/internal/secrets"
)

const policyFile = "settings.json"
const legacyScope = "native-watch-v1: bounded sanitized host evidence for checked text-only assessment; no response actions"
const ReviewScope = "continuous-watch-v2: bounded sanitized evidence from explicitly selected source lanes; checked text-only assessment; aggregate daily input and output allowance"
const (
	NativeOnly           = "native"
	NativeSensors        = "native+sensors"
	NativeInvestigations = "native+investigations"
	LocalDailyDefault    = 120000
	CloudDailyDefault    = 24000
	DefaultMaxOutput     = 384
	LocalHourlyDefault   = 12
	CloudHourlyDefault   = 4
)

// All fields are comparable so a running worker can detect an operator change.
// KeyRevision is a random public nonce, independent of the credential value.
type Settings struct {
	Enabled            bool      `json:"enabled"`
	Provider           string    `json:"provider"`
	Model              string    `json:"model"`
	MinLevel           string    `json:"minimum_level"`
	MaxPerHour         int       `json:"max_per_hour"`
	MaxTokens          int       `json:"max_output_tokens"`
	MaxTokensPerDay    int       `json:"max_tokens_per_day"`
	WorkflowScope      string    `json:"workflow_scope"`
	WorkflowSince      time.Time `json:"workflow_since,omitempty"`
	Desktop            bool      `json:"desktop"`
	Revision           uint64    `json:"revision"`
	RemoteConsent      string    `json:"remote_consent,omitempty"`
	RemoteSince        time.Time `json:"remote_since,omitempty"`
	ResumeSince        time.Time `json:"resume_since,omitempty"`
	KeyRevision        string    `json:"-"`
	WebhookHost        string    `json:"-"`
	WebhookRevision    string    `json:"-"`
	GrantedKeyRevision string    `json:"granted_key_revision,omitempty"`
}

var (
	ErrPolicy  = errors.New("AI watch settings contain an invalid policy; review and replace the settings")
	ErrChanged = errors.New("AI watch settings changed. Reopen the monitor to review the current settings")
	ErrConsent = errors.New("continuous cloud review requires explicit consent for this store, provider, model and limits")
	ErrPrivate = errors.New("AI watch settings and credentials must be private regular files owned by the collector account")
	ErrKey     = errors.New("no usable service key for this provider. Open AI watch credentials in the TUI")
)

func Default() Settings {
	return Settings{Enabled: true, Provider: "ollama", Model: "auto", MinLevel: "medium", MaxPerHour: LocalHourlyDefault, MaxTokens: DefaultMaxOutput, MaxTokensPerDay: LocalDailyDefault, WorkflowScope: NativeSensors, Desktop: true}
}

func scopeRank(s string) int {
	switch s {
	case NativeOnly:
		return 0
	case NativeSensors:
		return 1
	case NativeInvestigations:
		return 2
	}
	return -1
}

// ScopeDescription is shared by the preview and configuration result.
func ScopeDescription(scope string) string {
	switch scope {
	case NativeOnly:
		return "native host events"
	case NativeSensors:
		return "native host events and eligible Suricata/Wazuh sensor observations"
	case NativeInvestigations:
		return "native host and sensor observations, plus evidence from investigations explicitly queued by an operator (including imported tool, patch and intelligence findings)"
	default:
		return "unsupported scope"
	}
}

func Supported(provider string) bool {
	for _, p := range outbound.Providers() {
		if p.ID == provider {
			return !p.Local || p.ID == "ollama"
		}
	}
	return false
}
func validModel(value string) bool {
	return value != "" && len(value) <= 200 && len(secrets.FindSecrets(value)) == 0 && utf8.ValidString(value) && strings.TrimSpace(value) == value && strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}
func (s Settings) Validate() error {
	if !Supported(s.Provider) {
		return errors.New("choose a supported AI monitor provider")
	}
	if !validModel(s.Model) || s.Provider != "ollama" && s.Model == "auto" {
		return errors.New("choose an installed local model or an explicit cloud model ID")
	}
	if !slices.Contains([]string{"low", "medium", "high", "critical"}, s.MinLevel) {
		return errors.New("choose a minimum level of low, medium, high or critical")
	}
	if scopeRank(s.WorkflowScope) < 0 {
		return errors.New("choose a supported monitor evidence scope")
	}
	if s.MaxTokensPerDay < 1 || s.MaxTokensPerDay > 100_000_000 {
		return errors.New("daily combined token allowance must be between 1 and 100000000")
	}
	if s.MaxPerHour < 1 || s.MaxPerHour > 1000 {
		return errors.New("maximum reviews per hour must be between 1 and 1000")
	}
	if s.MaxTokens < 128 || s.MaxTokens > 4096 {
		return errors.New("maximum output tokens per review must be between 128 and 4096")
	}
	return nil
}

func dbFile(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) || path == "/" || strings.ContainsRune(path, 0) {
		return "", errors.New("the watcher needs an absolute local SQLite path")
	}
	path = filepath.Clean(path)
	if path == "/" {
		return "", errors.New("the watcher needs a local SQLite file")
	}
	parent := filepath.Dir(path)
	// The parent can be absent before first setup. Once it exists resolve
	// aliases (including macOS /var → /private/var) consistently for consent.
	if real, err := filepath.EvalSymlinks(parent); err == nil {
		parent = real
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", ErrPrivate
	}
	return filepath.Join(parent, filepath.Base(path)), nil
}

func grant(path string, s Settings) string {
	return consentHash(ReviewScope, path, s, strconv.Itoa(s.MaxTokensPerDay), s.WorkflowScope, s.WorkflowSince.UTC().Format(time.RFC3339Nano))
}
func consentHash(scope, path string, s Settings, extras ...string) string {
	fields := []string{scope, path, s.Provider, outbound.Destination(s.Provider), s.Model, s.GrantedKeyRevision, s.MinLevel, strconv.Itoa(s.MaxPerHour), strconv.Itoa(s.MaxTokens), strconv.FormatBool(s.Desktop), s.RemoteSince.UTC().Format(time.RFC3339Nano)}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(append(fields, extras...), "\x00"))))
}

// The private directory stays alongside the chosen SQLite file, allowing the
// login TUI and boot service running as its owner to resolve exactly the same key.
func openPrivate(db string, create bool) (*os.Root, error) {
	dir := db + ".ai-watch"
	if create {
		parent := filepath.Dir(dir)
		if err := os.MkdirAll(parent, 0700); err != nil {
			return nil, ErrPrivate
		}
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, ErrPrivate
		}
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil || !info.IsDir() || !privateFile(info) {
		return nil, ErrPrivate
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, ErrPrivate
	}
	opened, err := r.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		r.Close()
		return nil, ErrPrivate
	}
	return r, nil
}
func privateFile(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0077 == 0
}
func readPrivate(r *os.Root, name string, limit int64) ([]byte, error) {
	f, err := r.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, ErrPrivate
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !privateFile(info) || info.Size() > limit {
		return nil, ErrPrivate
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, ErrPrivate
	}
	return data, nil
}
func decode(data []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return ErrPrivate
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return ErrPrivate
	}
	return nil
}
func readSettings(r *os.Root, path string) (Settings, error) {
	b, err := readPrivate(r, policyFile, 4096)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Settings{}, err
	}
	var s Settings
	if err := decode(b, &s); err != nil {
		return Settings{}, ErrPolicy
	}
	// Before daily budgets and workflow lanes existed, every explicit grant
	// covered native host evidence only. Never infer additional lanes for it.
	var presence map[string]json.RawMessage
	if json.Unmarshal(b, &presence) != nil {
		return Settings{}, ErrPolicy
	}
	legacy := presence["max_tokens_per_day"] == nil && presence["workflow_scope"] == nil && presence["workflow_since"] == nil
	if legacy {
		s.WorkflowScope = NativeOnly
		s.MaxTokensPerDay = CloudDailyDefault
		if s.Provider == "ollama" {
			s.MaxTokensPerDay = LocalDailyDefault
		}
	}
	if err := s.Validate(); err != nil {
		return Settings{}, ErrPolicy
	}
	if s.Revision == 0 {
		return Settings{}, ErrPolicy
	}
	expected := grant(path, s)
	if legacy {
		expected = consentHash(legacyScope, path, s)
	}
	if s.Enabled && s.Provider != "ollama" && (s.RemoteSince.IsZero() || s.RemoteConsent != expected) {
		return s, ErrConsent
	}
	return s, nil
}

func Load(path string) (Settings, error) { return read(path, false) }

// Editable permits an owner to replace a stale cloud grant or forget a broken
// credential/hook. Only Load is valid for dispatch decisions.
func Editable(path string) (Settings, error) { return read(path, true) }

func read(path string, editing bool) (Settings, error) {
	db, err := dbFile(path)
	if err != nil {
		return Settings{}, err
	}
	r, err := openPrivate(db, false)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Settings{}, err
	}
	defer r.Close()
	s, err := readSettings(r, db)
	if editing && errors.Is(err, ErrPolicy) {
		s = Default()
		s.Enabled = false
		err = nil
	}
	if editing && errors.Is(err, ErrConsent) {
		s.Enabled = false
		err = nil
	}
	if err != nil {
		return Settings{}, err
	}
	if s.Provider != "ollama" {
		k, err := readKey(r, s.Provider)
		if err == nil {
			s.KeyRevision = k.Revision
			clear(k.Value)
		} else if !editing && !errors.Is(err, os.ErrNotExist) {
			return Settings{}, err
		}
	}
	h, err := readHook(r, db)
	if err == nil {
		s.WebhookHost, _ = WebhookHost(h.URL)
		s.WebhookRevision = h.Revision
	} else if !editing && !errors.Is(err, os.ErrNotExist) {
		return Settings{}, err
	}
	return s, nil
}

func Save(path string, s Settings) error { return save(path, s, false) }

// ConfirmRemote records the actual time of explicit recurring cloud consent.
// Every grant begins a new ingestion-time fence, including after a pause.
func ConfirmRemote(path string, s Settings) error { return save(path, s, true) }
func save(path string, s Settings, approved bool) error {
	if err := s.Validate(); err != nil {
		return err
	}
	db, err := dbFile(path)
	if err != nil {
		return err
	}
	r, err := openPrivate(db, true)
	if err != nil {
		return err
	}
	defer r.Close()
	unlock, err := lock(r)
	if err != nil {
		return err
	}
	defer unlock()
	// A just-created parent might previously have contained an unresolved alias.
	db, err = dbFile(path)
	if err != nil {
		return err
	}
	current, err := readSettings(r, db)
	if err != nil && !errors.Is(err, ErrPolicy) && !errors.Is(err, ErrConsent) {
		return err
	}
	if s.Revision != current.Revision {
		return ErrChanged
	}
	// The save under this lock is the authorization boundary; a caller's stale
	// timestamps must never reopen observations ingested during a rapid pause.
	now := time.Now().UTC()
	s.WorkflowSince = current.WorkflowSince
	if s.Enabled && scopeRank(s.WorkflowScope) > scopeRank(current.WorkflowScope) && now.After(s.WorkflowSince) {
		s.WorkflowSince = now
	}
	s.ResumeSince = current.ResumeSince
	if s.Enabled && (!current.Enabled || err != nil) && now.After(s.ResumeSince) {
		s.ResumeSince = now
	}
	if s.Enabled && s.Provider != "ollama" {
		if !approved {
			return ErrConsent
		}
		k, err := readKey(r, s.Provider)
		if err != nil {
			return ErrKey
		}
		clear(k.Value)
		if s.KeyRevision != "" && s.KeyRevision != k.Revision {
			return ErrChanged
		}
		s.GrantedKeyRevision = k.Revision
		s.RemoteSince = now
		s.RemoteConsent = grant(db, s)
	} else {
		s.GrantedKeyRevision = ""
		s.RemoteSince = time.Time{}
		s.RemoteConsent = ""
	}
	s.Revision++
	s.KeyRevision = ""
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return ErrPrivate
	}
	return atomicWrite(r, policyFile, append(data, '\n'))
}

func lock(r *os.Root) (func(), error) {
	f, err := r.OpenFile(".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ErrPrivate
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !privateFile(info) {
		f.Close()
		return nil, ErrPrivate
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, ErrChanged
	}
	return func() { f.Close() }, nil
}

func atomicWrite(r *os.Root, name string, data []byte) error {
	// O_EXCL inside the pinned directory keeps both creation and rename private.
	id, err := nonce()
	if err != nil {
		return err
	}
	temp := ".new-" + id
	f, err := r.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrPrivate
	}
	defer r.Remove(temp)
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return ErrPrivate
	}
	if err = f.Sync(); err != nil {
		return ErrPrivate
	}
	if err = f.Close(); err != nil {
		return ErrPrivate
	}
	if err = r.Rename(temp, name); err != nil {
		return ErrPrivate
	}
	return syncDirectory(r)
}

func syncDirectory(r *os.Root) error {
	dir, err := r.Open(".")
	if err != nil {
		return ErrPrivate
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return ErrPrivate
	}
	return nil
}
