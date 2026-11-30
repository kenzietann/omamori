// Package hostservice installs and controls the native, OS-supervised SIEM collector.
package hostservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

const linuxName = "omamori-siem.service"
const macName = "io.github.kenzietann.omamori.siem"
const marker = "Omamori native SIEM service v1: "

type Layout struct {
	Scope, Owner, StartMode, Database, Binary, Unit string
}

type Status struct {
	Installed, Running, Enabled               bool
	State, Detail, Database, Owner, StartMode string
}

type Manager struct {
	Layout            Layout
	goos, uid, source string
	root              bool
	journalGroup      bool
	peer              *Manager
	run               func(context.Context, string, ...string) (string, error)
}

type metadata struct {
	Database string
	Owner    string
	UID      string
}

// New resolves the platform paths without creating files or contacting the service manager.
// A system service installed under sudo runs as the original account, preserving ownership
// of the SQLite database shared with the TUI.
func New(scope, database string) (*Manager, error) {
	m, err := resolveManager(scope, database)
	if err != nil {
		return nil, err
	}
	if database == "" {
		meta, raw, err := m.installed()
		if err != nil {
			return nil, err
		}
		if raw != nil {
			m.Layout.Database = meta.Database
		}
	}
	return m, nil
}

func resolveManager(scope, database string) (*Manager, error) {
	id := strconv.Itoa(os.Geteuid())
	if scope == "system" && os.Geteuid() == 0 && os.Getenv("SUDO_UID") != "" {
		id = os.Getenv("SUDO_UID")
	}
	account, err := user.LookupId(id)
	if err != nil {
		return nil, errors.New("cannot resolve the collector's operating-system account")
	}
	home := account.HomeDir
	if scope == "user" && os.Geteuid() != 0 {
		if home, err = os.UserHomeDir(); err != nil {
			return nil, err
		}
	}
	if os.Geteuid() == 0 && account.Uid == "0" {
		if resolved, e := filepath.EvalSymlinks(home); e == nil {
			home = resolved
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	m, err := newManager(runtime.GOOS, scope, home, account.Username, account.Uid, database, exe)
	if err != nil {
		return nil, err
	}
	m.root = os.Geteuid() == 0
	peerScope := "system"
	if scope == "system" {
		peerScope = "user"
	}
	m.peer, err = newManager(runtime.GOOS, peerScope, home, account.Username, account.Uid, database, exe)
	if err != nil {
		return nil, err
	}
	if scope == "user" && runtime.GOOS == "linux" && os.Geteuid() != 0 {
		config, err := os.UserConfigDir()
		if err != nil {
			return nil, err
		}
		m.Layout.Unit = filepath.Join(config, "systemd", "user", linuxName)
	}
	if runtime.GOOS == "linux" && scope == "system" {
		_, err := user.LookupGroup("systemd-journal")
		m.journalGroup = err == nil
	}

	return m, nil
}

func newManager(goos, scope, home, owner, uid, database, exe string) (*Manager, error) {
	if scope != "user" && scope != "system" {
		return nil, errors.New("choose user or system service scope")
	}
	if !filepath.IsAbs(home) || !validText(home) || owner == "" || !validText(owner) {
		return nil, errors.New("invalid service account or home folder")
	}
	if _, err := strconv.ParseUint(uid, 10, 32); err != nil {
		return nil, errors.New("invalid service account ID")
	}
	if database == "" {
		database = filepath.Join(home, "omamori-data", "omamori.db")
	}
	if !filepath.IsAbs(database) || !validText(database) || strings.Contains(database, "?") || filepath.Clean(database) == "/" {
		return nil, errors.New("choose an absolute SQLite file path for the host service")
	}
	layout := Layout{Scope: scope, Owner: owner, Database: filepath.Clean(database), StartMode: "at user login"}
	if scope == "system" {
		layout.StartMode = "at system boot"
	}
	switch goos {
	case "linux":
		layout.Unit = filepath.Join(home, ".config", "systemd", "user", linuxName)
		layout.Binary = filepath.Join(home, ".local", "share", "omamori", "siem-service", "omamori")
		if scope == "system" {
			layout.Unit = "/etc/systemd/system/" + linuxName
			layout.Binary = "/opt/omamori-siem/bin/omamori"
		}
	case "darwin":
		layout.Unit = filepath.Join(home, "Library", "LaunchAgents", macName+".plist")
		layout.Binary = filepath.Join(home, "Library", "Application Support", "Omamori", "SIEM", "omamori")
		if scope == "system" {
			layout.Unit = "/Library/LaunchDaemons/" + macName + ".plist"
			layout.Binary = "/Library/Application Support/Omamori/SIEM/omamori"
		}
	default:
		return nil, errors.New("native services support Linux with systemd and macOS with launchd")
	}
	return &Manager{Layout: layout, goos: goos, uid: uid, source: exe, run: runCommand}, nil
}

func validText(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}

func runCommand(ctx context.Context, path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	// systemctl --user needs the caller's bus and runtime directory.
	if len(args) > 0 && args[0] == "--user" && os.Geteuid() != 0 {
		for _, key := range []string{"HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"} {
			if value, ok := os.LookupEnv(key); ok {
				cmd.Env = append(cmd.Env, key+"="+value)
			}
		}
	}
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return string(out), err
}

func (m *Manager) marker() string {
	data, _ := json.Marshal(metadata{m.Layout.Database, m.Layout.Owner, m.uid})
	return marker + base64.StdEncoding.EncodeToString(data)
}

func (m *Manager) installed() (metadata, []byte, error) {
	if m.root {
		owner := uint32(0)
		return m.readDefinition(&owner)
	}
	return m.readDefinition(nil)
}

func (m *Manager) readDefinition(owner *uint32) (metadata, []byte, error) {
	f, err := os.OpenFile(m.Layout.Unit, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return metadata{}, nil, nil
	}
	if err != nil {
		return metadata{}, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return metadata{}, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return metadata{}, nil, errors.New("service definition is not a regular Omamori file")
	}
	if owner != nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != *owner || info.Mode().Perm()&0022 != 0 {
			return metadata{}, nil, errors.New("the service definition is not owned exclusively by its installer")
		}
	}

	raw, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if len(raw) > 64<<10 {
		return metadata{}, nil, errors.New("the service definition is too large")
	}
	if err != nil {
		return metadata{}, nil, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		encoded, ok := strings.CutPrefix(line, "# "+marker)
		if !ok {
			encoded, ok = strings.CutPrefix(line, "<!-- "+marker)
			if ok {
				encoded, ok = strings.CutSuffix(encoded, " -->")
			}
		}
		if !ok {
			continue
		}
		data, err := base64.StdEncoding.DecodeString(encoded)
		var meta metadata
		if err != nil || json.Unmarshal(data, &meta) != nil || !filepath.IsAbs(meta.Database) || !validText(meta.Database) || !validText(meta.Owner) || meta.Owner == "" {
			break
		}
		return meta, raw, nil
	}
	return metadata{}, nil, errors.New("the service definition already exists and is not managed by Omamori")
}

func (m *Manager) Status(ctx context.Context) (Status, error) {
	s := Status{Owner: m.Layout.Owner, Database: m.Layout.Database, StartMode: m.Layout.StartMode, State: "not installed"}
	meta, raw, err := m.installed()
	if err != nil {
		return s, err
	}
	if raw == nil {
		return s, nil
	}
	s.Installed, s.Owner, s.Database = true, meta.Owner, meta.Database
	s, err = m.inspect(ctx, s)
	if err == nil && !m.hasExecutable() {
		s.Detail = "managed executable missing or unusable; run siem install again"
		if !s.Running {
			s.State = "incomplete"
		}
	}
	return s, err
}
func (m *Manager) hasExecutable() bool {
	st, err := os.Lstat(m.Layout.Binary)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
		return false
	}
	return !m.root || protectedRootFile(st)
}

func (m *Manager) Apply(ctx context.Context, action string, progress func(string)) error {
	switch action {
	case "install", "start", "stop", "uninstall":
	default:
		return errors.New("unknown service operation")
	}
	if m.Layout.Scope == "system" && !m.root {
		command := "sudo omamori siem " + action + " --scope system"
		if action == "install" {
			command += " --db '" + strings.ReplaceAll(m.Layout.Database, "'", "'\"'\"'") + "'"
		}
		return fmt.Errorf("system service administration requires administrator privileges; run %s", command)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if progress == nil {
		progress = func(string) {}
	}
	if m.root {
		if m.Layout.Scope == "user" && os.Getenv("SUDO_UID") != "" && os.Getenv("SUDO_UID") != "0" {
			return errors.New("install a user service as your normal account without sudo, or select --scope system for boot")
		}
		for _, name := range []string{m.Layout.Unit, m.Layout.Binary} {
			if err := trustedParents(filepath.Dir(name)); err != nil {
				return err
			}
		}
	}
	if m.root && m.uid == "0" && action == "install" {
		if err := trustedParents(filepath.Dir(m.Layout.Database)); err != nil {
			return err
		}
		for _, suffix := range []string{"", "-wal", "-shm", "-journal", ".collector.lock"} {
			info, err := os.Lstat(m.Layout.Database + suffix)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || !info.Mode().IsRegular() || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
				return errors.New("a collector running as root requires an administrator-owned database and sidecars")
			}
		}
	}
	if action == "install" {
		if err := m.checkPeer(ctx); err != nil {
			return err
		}
	}
	_, existing, err := m.installed()
	if err != nil {
		return err
	}
	if action != "install" {
		if existing == nil {
			if action == "uninstall" || action == "stop" {
				return nil
			}
			return errors.New("install this service before starting it")
		}
	}
	progress("Checking the operating-system service manager")
	if err := m.probe(ctx); err != nil {
		return err
	}
	binDir := filepath.Dir(m.Layout.Binary)
	dirMode := os.FileMode(0700)
	if m.Layout.Scope == "system" {
		dirMode = 0755
	}
	if err := makeServiceDirectories(binDir, dirMode); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(binDir, ".control.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another service operation is in progress; retry after it finishes")
	}
	meta, old, err := m.installed()
	if err != nil {
		return err
	}
	if action == "install" && old != nil && meta.UID != m.uid {
		return fmt.Errorf("the system collector already belongs to %s; use that account to update it", meta.Owner)
	}
	if old == nil && action != "install" {
		if action == "start" {
			return errors.New("the service was removed; install it before starting")
		}
		return nil
	}
	switch action {
	case "install":
		if _, err := os.Lstat(m.Layout.Binary); old == nil && err == nil {
			return errors.New("the managed binary path is occupied without a matching service definition")
		}
		def, err := m.definition()
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(m.Layout.Unit), dirMode); err != nil {
			return err
		}
		progress("Preparing the managed collector executable")
		stage, err := stageBinary(m.source, m.Layout.Binary, m.root)
		if err != nil {
			return err
		}
		if stage != "" {
			defer os.Remove(stage)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !bytes.Equal(old, def) {
			progress("Installing the service definition")
			if err := writeAtomic(m.Layout.Unit, def, 0644); err != nil {
				return err
			}
		}
		if stage != "" {
			if err := os.Rename(stage, m.Layout.Binary); err != nil {
				return fmt.Errorf("collector installation incomplete; retry install: %w", err)
			}
		}
		if m.Layout.Scope == "system" {
			if err := repairManagedTraversal(binDir); err != nil {
				return err
			}
		}
		progress("Enabling and starting the collector")
		// A previous install may have stopped between file publication and
		// activation. Always reload on install, including on an identical retry.
		if err := m.activateVerified(ctx, true); err != nil {
			return fmt.Errorf("service files are installed; retry install to finish activation: %w", err)
		}
		return nil
	case "start":
		if !m.hasExecutable() {
			return errors.New("the installed collector executable is missing or unusable; run siem install again")
		}
		progress("Enabling and starting the collector")
		return m.activateVerified(ctx, false)
	case "stop":
		progress("Disabling and stopping the collector")
		return m.deactivate(ctx)
	default:
		progress("Stopping the collector and removing its service definition")
		if err := m.deactivate(ctx); err != nil {
			return err
		}
		// Remove the binary first so an interrupted removal retains its ownership marker.
		if err := os.Remove(m.Layout.Binary); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Remove(m.Layout.Unit); err != nil {
			return err
		}
		if m.goos == "linux" {
			return m.systemctl(ctx, "daemon-reload")
		}
		return nil
	}
}

// New system directories must be searchable by the configured service
// account, including when an administrator installs with umask 077.
func makeServiceDirectories(dir string, mode os.FileMode) error {
	if mode == 0700 {
		return os.MkdirAll(dir, mode)
	}
	info, err := os.Lstat(dir)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("service path is not a directory: %s", dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := makeServiceDirectories(filepath.Dir(dir), mode); err != nil {
		return err
	}
	if err := os.Mkdir(dir, mode); err != nil {
		return err
	}
	return os.Chmod(dir, mode)
}

// An earlier installer could have created the two Omamori-owned directories
// with mode 0700. Add search permission only to that managed tree.
// Apply validates the root-owned parent chain before calling this function.
func repairManagedTraversal(dir string) error {
	for _, path := range []string{filepath.Dir(dir), dir} {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("service path is not a directory: %s", path)
		}
		if info.Mode().Perm()&0111 != 0111 {
			if err := os.Chmod(path, info.Mode().Perm()|0111); err != nil {
				return err
			}
		}
	}
	return nil
}

// A privileged installer must not traverse a user-controlled service or executable directory.
func trustedParents(dir string) error {
	for current := dir; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil {
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || !info.IsDir() || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
				return fmt.Errorf("the system service requires root-owned directories without group or world write permission: %s", current)
			}
		}
		if current == filepath.Dir(current) {
			return nil
		}
	}
}

func writeAtomic(name string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".definition-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Chmod(mode); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), name)
}

// Staging makes go-run binaries durable and replaces an old executable atomically, including upgrades.
func protectedRootFile(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0022 == 0
}

func stageBinary(source, destination string, privileged bool) (string, error) {
	src, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("the running executable cannot be installed as a service")
	}
	file, err := os.CreateTemp(filepath.Dir(destination), ".collector-*")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		file.Close()
		if !ok {
			os.Remove(file.Name())
		}
	}()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(file, h), src); err != nil {
		return "", err
	}
	if err := file.Chmod(0755); err != nil {
		return "", err
	}
	if err := file.Sync(); err != nil {
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	old, err := os.OpenFile(destination, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer old.Close()
		st, err := old.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return "", errors.New("the managed executable is not a regular file")
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, old); err != nil {
			return "", err
		}
		if bytes.Equal(h.Sum(nil), hash.Sum(nil)) && st.Mode().Perm() == 0755 && (!privileged || protectedRootFile(st)) {
			return "", nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	ok = true
	return file.Name(), nil
}
