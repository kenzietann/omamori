package main

import (
	"context"
	tea "github.com/charmbracelet/bubbletea"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/kenzietann/omamori/internal/tui"
)

func TestDefenderSessionCredentialsOverrideEnvironmentAndClearOnForget(t *testing.T) {
	const tenant = "11111111-1111-1111-1111-111111111111"
	const app = "22222222-2222-2222-2222-222222222222"
	const sessionTenant = "33333333-3333-3333-3333-333333333333"
	const sessionApp = "44444444-4444-4444-4444-444444444444"
	const envSecret = "synthetic-env-value"
	const sessionSecret = "synthetic-q-session-value"
	b := homeBackend(t, t.TempDir(), nil)
	b.env.lookupEnv = func(k string) string {
		return map[string]string{"OMAMORI_MDE_TENANT_ID": tenant, "OMAMORI_MDE_CLIENT_ID": app, "OMAMORI_MDE_CLIENT_SECRET": envSecret}[k]
	}
	var authApp, authSecret string
	b.defenderTransport = mdeRoundTrip(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		form, err := url.ParseQuery(string(body))
		if err != nil {
			t.Fatal(err)
		}
		authApp, authSecret = form.Get("client_id"), form.Get("client_secret")
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"synthetic"}`)), Header: make(http.Header), Request: r}, nil
	})
	m := tui.New(b.config.Target, b, tui.Defaults{})
	msg := func(tp tea.KeyType, chars string) {
		next, _ := m.Update(tea.KeyMsg{Type: tp, Runes: []rune(chars)})
		m = next.(tui.Model)
	}
	msg(tea.KeyUp, "")
	msg(tea.KeyUp, "")
	msg(tea.KeyEnter, "")
	msg(tea.KeyDown, "")
	msg(tea.KeyEnter, "")
	if !strings.Contains(m.View(), "Client secret (hidden)") {
		t.Fatal("missing credential form")
	}
	// Existing public IDs are prefilled. Clearing a field never sends its value to scrollback.
	for _, v := range []string{sessionTenant, sessionApp} {
		msg(tea.KeyCtrlU, "")
		msg(tea.KeyRunes, v)
		msg(tea.KeyEnter, "")
	}
	msg(tea.KeyRunes, sessionSecret)
	if !strings.Contains(m.View(), "•••") || strings.Contains(m.View()+m.Printed(), sessionSecret) {
		t.Fatal("the secret field was not masked")
	}
	msg(tea.KeyEnter, "")
	if !strings.Contains(m.View(), "Defender credentials: session") || strings.Contains(m.View()+m.Printed(), sessionSecret) {
		t.Fatal("bad session configuration status")
	}
	msg(tea.KeyDown, "")
	msg(tea.KeyEnter, "")
	if !strings.Contains(m.View(), "Defender credentials: environment") || strings.Contains(m.View()+m.Printed(), sessionSecret) {
		t.Fatal("forget did not restore environment")
	}

	entry := []rune(sessionSecret)
	configured, err := b.SetDefenderSession(sessionTenant, sessionApp, entry)
	if err != nil {
		t.Fatal(err)
	}
	clear(entry)
	over := configured.(backend)
	owned := over.defenderSession.secret
	client, err := over.defenderClient(over.DefenderConnection())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Authenticate(context.Background()); err != nil || authApp != sessionApp || authSecret != sessionSecret {
		t.Fatal("session credentials not used for authentication")
	}
	plan, err := over.prepareContainment(tui.DefenderOptions{Action: "lookup", Device: "fixture"})
	if err != nil || !strings.Contains(plan.Summary, sessionTenant) || strings.Contains(plan.Summary+plan.ConsentText+plan.Preview, sessionSecret) {
		t.Fatal("bad plan redaction")
	}
	forgotten := over.ForgetDefenderSession().(backend)
	for _, r := range owned {
		if r != 0 {
			t.Fatal("session storage retained the forgotten secret")
		}
	}
	plan.Confirm()
	if _, err := plan.Run(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "connection changed") {
		t.Fatal("a previous plan retained forgotten credentials")
	}
	client, err = forgotten.defenderClient(forgotten.DefenderConnection())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Authenticate(context.Background()); err != nil || authApp != app || authSecret != envSecret {
		t.Fatal("environment credential fallback failed")
	}
}
