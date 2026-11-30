package hostservice

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// Automatic discovery never redirects an elevated command through another user's
// definition. Explicit service status still explains unreadable or occupied units.
func ownedInstallation(database string) (scope, db string) {
	uid := os.Geteuid()
	if uid == 0 {
		return "", ""
	}
	for _, kind := range []string{"user", "system"} {
		m, err := resolveManager(kind, "")
		if err != nil {
			continue
		}
		expected := uint32(uid)
		if kind == "system" {
			expected = 0
		}
		meta, raw, err := m.readDefinition(&expected)
		if err == nil && raw != nil && meta.UID == strconv.Itoa(uid) && (database == "" || filepath.Clean(database) == filepath.Clean(meta.Database)) {
			return kind, meta.Database
		}
	}
	return "", ""
}

// InstalledDatabase selects an existing operator-owned definition for a fresh terminal.
func InstalledDatabase() (string, error) { _, db := ownedInstallation(""); return db, nil }

// InstalledScope identifies the operator's existing service for the given SQLite destination.
func InstalledScope(database string) (string, error) {
	if database == "" {
		return "", nil
	}
	scope, _ := ownedInstallation(database)
	return scope, nil
}

// Do not start a competing collector or leave it enabled for the next login or
// boot. A service in another scope may exist but be stopped and disabled.
func (m *Manager) checkPeer(ctx context.Context) error {
	p := m.peer
	if p == nil {
		return nil
	}
	uid, err := strconv.ParseUint(m.uid, 10, 32)
	if err != nil {
		return err
	}
	owner := uint32(0)
	if p.Layout.Scope == "user" {
		owner = uint32(uid)
	}
	meta, raw, err := p.readDefinition(&owner)
	if err != nil || raw == nil || meta.UID != m.uid || filepath.Clean(meta.Database) != filepath.Clean(m.Layout.Database) {
		return nil
	}

	prefix := ""
	if p.Layout.Scope == "system" && !m.root {
		prefix = "sudo "
	}
	conflict := fmt.Errorf("the %s service for %s is enabled or active on this database; stop it from that account with %somamori siem stop --scope %s before switching scopes", p.Layout.Scope, meta.Owner, prefix, p.Layout.Scope)
	if m.goos == "linux" && m.root && p.Layout.Scope == "user" && m.uid != "0" {
		// Root's systemctl --user would inspect the administrator's bus. Our
		// login unit is enabled through this link, and stop disables and stops it.
		_, err := os.Lstat(filepath.Join(filepath.Dir(p.Layout.Unit), "default.target.wants", linuxName))
		if err == nil {
			return conflict
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("cannot inspect the existing login service: %w", err)
	}
	status, err := p.inspect(ctx, Status{})
	if err != nil {
		return fmt.Errorf("cannot verify whether the existing %s registration is active for this database: %w", p.Layout.Scope, err)
	}
	if status.Enabled || status.Running {
		return conflict
	}
	return nil
}
