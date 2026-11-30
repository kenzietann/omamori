package main

import (
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/kenzietann/omamori/internal/defender"
	"github.com/kenzietann/omamori/internal/tui"
)

// Session overrides belong to one running TUI. Its backend copies share the same
// buffer so replacing or forgetting credentials also clears earlier copies.
type sessionDefender struct {
	mu          sync.Mutex
	tenant, app string
	secret      []rune
}

func (b backend) DefenderConnection() (source, tenant, app string) {
	if s := b.defenderSession; s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.secret) > 0 {
			return "session", s.tenant, s.app
		}
	}
	if env := b.storageEnv().lookupEnv; env != nil {
		tenant, app = env("OMAMORI_MDE_TENANT_ID"), env("OMAMORI_MDE_CLIENT_ID")
		if defender.ValidApplicationID(tenant) && defender.ValidApplicationID(app) && env("OMAMORI_MDE_CLIENT_SECRET") != "" {
			return "environment", tenant, app
		}
	}
	return "not configured", "", ""
}

func (b backend) SetDefenderSession(tenant, app string, secret []rune) (tui.Backend, error) {
	tenant, app = strings.TrimSpace(tenant), strings.TrimSpace(app)
	switch {
	case !defender.ValidApplicationID(tenant):
		return b, errors.New("Enter the tenant ID as a GUID.")
	case !defender.ValidApplicationID(app):
		return b, errors.New("Enter the application ID as a GUID.")
	case len(secret) > 4096:
		return b, errors.New("The client secret is too long.")
	case len(secret) == 0:
		return b, errors.New("Enter the Defender application's secret value.")
	}
	updated := &sessionDefender{tenant: tenant, app: app, secret: slices.Clone(secret)}
	b.clearDefenderSession()
	b.defenderSession = updated
	return b, nil
}

func (b *backend) clearDefenderSession() {
	if s := b.defenderSession; s != nil {
		s.mu.Lock()
		clear(s.secret)
		s.secret = nil
		s.mu.Unlock()
		b.defenderSession = nil
	}
}
func (b backend) ForgetDefenderSession() tui.Backend {
	b.clearDefenderSession()
	return b
}
