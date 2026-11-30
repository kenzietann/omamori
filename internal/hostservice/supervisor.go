package hostservice

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func (m *Manager) definition() ([]byte, error) {
	if m.goos == "linux" {
		// Both systemd specifiers (%) and environment substitution ($) are active
		// in ExecStart, even inside quoted arguments.
		quote := func(arg string) string {
			return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$").Replace(arg) + `"`
		}
		target, account := "default.target", ""
		if m.Layout.Scope == "system" {
			target, account = "multi-user.target", "User="+m.uid+"\n"
			if m.journalGroup {
				account += "SupplementaryGroups=systemd-journal\n"
			}
		}
		def := "# " + m.marker() + "\n[Unit]\nDescription=Omamori host SIEM collector\nAfter=systemd-journald.service\n\n[Service]\nType=simple\n" + account +
			"ExecStart=" + quote(m.Layout.Binary) + " siem collect --db " + quote(m.Layout.Database) + "\nRestart=always\nRestartSec=10s\nNoNewPrivileges=true\nUMask=0077\n\n[Install]\nWantedBy=" + target + "\n"
		return []byte(def), nil
	}
	escape := func(value string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(value))
		return b.String()
	}
	var def strings.Builder
	fmt.Fprintf(&def, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<!-- %s -->\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>%s</string>\n", m.marker(), macName)
	if m.Layout.Scope == "system" {
		fmt.Fprintf(&def, "<key>UserName</key><string>%s</string>\n", escape(m.Layout.Owner))
	}
	def.WriteString("<key>ProgramArguments</key><array>\n")
	for _, arg := range []string{m.Layout.Binary, "siem", "collect", "--db", m.Layout.Database} {
		fmt.Fprintf(&def, "<string>%s</string>\n", escape(arg))
	}
	def.WriteString("</array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n<key>ThrottleInterval</key><integer>10</integer>\n<key>ProcessType</key><string>Background</string>\n</dict></plist>\n")
	return []byte(def.String()), nil
}

func (m *Manager) ctlPath() string {
	if m.goos == "darwin" {
		return "/bin/launchctl"
	}
	if _, err := os.Stat("/usr/bin/systemctl"); err == nil {
		return "/usr/bin/systemctl"
	}
	return "/bin/systemctl"
}

func (m *Manager) call(ctx context.Context, args ...string) (string, error) {
	if m.goos == "linux" && m.Layout.Scope == "user" {
		args = append([]string{"--user"}, args...)
	}
	out, err := m.run(ctx, m.ctlPath(), args...)
	if err == nil {
		return out, nil
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if errors.Is(err, os.ErrNotExist) {
		return out, errors.New("this host's native service manager is unavailable")
	}
	// launchctl print can contain unrelated job environment variables. Never
	// echo raw service-manager output in CLI/TUI errors.
	return out, fmt.Errorf("%s %s failed (%w)", filepath.Base(m.ctlPath()), strings.Join(args, " "), err)
}

func (m *Manager) systemctl(ctx context.Context, args ...string) error {
	_, err := m.call(ctx, args...)
	return err
}

func (m *Manager) domain() string {
	if m.Layout.Scope == "user" {
		return "gui/" + m.uid
	}
	return "system"
}

func (m *Manager) probe(ctx context.Context) error {
	if m.goos == "linux" {
		_, err := m.call(ctx, "show", "--property=Version")
		if err != nil && m.Layout.Scope == "user" {
			return fmt.Errorf("the systemd user manager could not be contacted; use an active login session or choose system scope: %w", err)
		}
		return err
	}
	// print-disabled probes the intended bootstrap domain without dumping unrelated jobs.
	_, err := m.call(ctx, "print-disabled", m.domain())
	if err != nil && m.Layout.Scope == "user" {
		return fmt.Errorf("the macOS login service manager could not be contacted; use a graphical login session or choose system scope: %w", err)
	}
	return err
}

func (m *Manager) inspect(ctx context.Context, s Status) (Status, error) {
	if m.goos == "linux" {
		out, err := m.call(ctx, "show", linuxName, "--property=LoadState,ActiveState,SubState,UnitFileState")
		if err != nil {
			return s, err
		}
		props := map[string]string{}
		for _, line := range strings.Split(out, "\n") {
			k, v, _ := strings.Cut(line, "=")
			props[k] = v
		}
		state := props["ActiveState"]
		if state == "" {
			return s, errors.New("systemd did not return a service state")
		}
		s.State, s.Detail, s.Enabled = state, props["SubState"], props["UnitFileState"] == "enabled"
		s.Running = state == "active" && s.Detail == "running"
		return s, nil
	}
	overrides, err := m.call(ctx, "print-disabled", m.domain())
	if err != nil {
		return s, err
	}
	s.Enabled = true
	for _, line := range strings.Split(overrides, "\n") {
		if key, state, ok := strings.Cut(line, "=>"); ok && strings.Trim(strings.TrimSpace(key), "\"") == macName {
			s.Enabled = strings.TrimSpace(state) != "disabled"
		}
	}
	state, loaded, err := m.macJob(ctx)
	if err != nil {
		return s, err
	}
	s.State = state
	s.Running = loaded && state == "running"
	if loaded {
		s.Detail = "registered with launchd"
	} else {
		s.Detail = "not registered in " + m.domain()
	}
	return s, nil
}

func (m *Manager) macJob(ctx context.Context) (state string, loaded bool, err error) {
	out, err := m.call(ctx, "print", m.domain()+"/"+macName)
	if err != nil {
		if strings.Contains(out, "Could not find service") || strings.Contains(out, "Could not find specified service") {
			return "stopped", false, nil
		}
		return "", false, err
	}
	// Only top-level service properties, before child dictionaries, describe this job.
	for _, line := range strings.Split(out, "\n") {
		if val, ok := strings.CutPrefix(strings.TrimSpace(line), "state = "); ok {
			return val, true, nil
		}
	}
	return "registered", true, nil
}

func (m *Manager) activate(ctx context.Context, changed bool) error {
	if m.goos == "linux" {
		if err := m.systemctl(ctx, "daemon-reload"); err != nil {
			return err
		}
		if err := m.systemctl(ctx, "enable", linuxName); err != nil {
			return err
		}
		verb := "start"
		if changed {
			verb = "restart"
		}
		return m.systemctl(ctx, verb, linuxName)
	}
	state, loaded, err := m.macJob(ctx)
	if err != nil {
		return err
	}
	target := m.domain() + "/" + macName
	if loaded && changed {
		if _, err = m.call(ctx, "bootout", target); err != nil {
			return err
		}
		// bootout may acknowledge while the old label is still being
		// unregistered. Observe its disappearance before treating any later
		// registration as the replacement.
		if err := m.waitForBootout(ctx); err != nil {
			return err
		}
		loaded = false
	}
	if _, err = m.call(ctx, "enable", target); err != nil {
		return err
	}
	if !loaded {
		return m.bootstrap(ctx)
	}
	if state != "running" {
		_, err = m.call(ctx, "kickstart", target)
		return err
	}
	return nil
}

func (m *Manager) activateVerified(ctx context.Context, changed bool) error {
	if err := m.activate(ctx, changed); err != nil {
		return err
	}
	wait, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	var runningSince time.Time
	for {
		s, err := m.inspect(wait, Status{})
		if err != nil {
			return err
		}
		if s.Running {
			now := time.Now()
			if runningSince.IsZero() {
				runningSince = now
			} else if now.Sub(runningSince) >= 300*time.Millisecond {
				return nil
			}
		} else {
			runningSince = time.Time{}
		}
		if s.State == "failed" || s.Detail == "auto-restart" {
			return fmt.Errorf("the collector did not stay running (%s). Check the service log for the startup error", s.State)
		}
		if err := waitForSupervisor(wait, 100*time.Millisecond); err != nil {
			return fmt.Errorf("the collector did not reach a running state (%s): %w", s.State, err)
		}
	}
}

func waitForSupervisor(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (m *Manager) waitForBootout(ctx context.Context) error {
	wait, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	for {
		_, loaded, err := m.macJob(wait)
		if err != nil {
			return err
		}
		if !loaded {
			return nil
		}
		if err := waitForSupervisor(wait, 100*time.Millisecond); err != nil {
			return fmt.Errorf("waiting for the previous launchd job to unload: %w", err)
		}
	}
}

func (m *Manager) bootstrap(ctx context.Context) error {
	wait, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	for delay := 100 * time.Millisecond; ; delay = min(2*delay, time.Second) {
		out, err := m.call(wait, "bootstrap", m.domain(), m.Layout.Unit)
		if err == nil {
			return nil
		}
		var exit *exec.ExitError
		eio := errors.Is(err, syscall.EIO) || errors.As(err, &exit) && exit.ExitCode() == 5 || strings.Contains(out, "Bootstrap failed: 5:")
		if !eio {
			return err
		}
		// On macOS a recently removed registration can briefly return EIO.
		// A failed acknowledgement can also leave the job already present.
		if _, loaded, checkErr := m.macJob(wait); checkErr != nil {
			return checkErr
		} else if loaded {
			return nil
		}
		if werr := waitForSupervisor(wait, delay); werr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("launchd bootstrap still reports EIO after retry: %w", err)
		}
		// Check once more after waiting: a delayed registration may have landed.
		if _, loaded, checkErr := m.macJob(wait); checkErr != nil {
			return checkErr
		} else if loaded {
			return nil
		}
	}
}

func (m *Manager) deactivate(ctx context.Context) error {
	if m.goos == "linux" {
		return m.systemctl(ctx, "disable", "--now", linuxName)
	}
	target := m.domain() + "/" + macName
	_, loaded, err := m.macJob(ctx)
	if err != nil {
		return err
	}
	if _, err = m.call(ctx, "disable", target); err != nil {
		return err
	}
	if loaded {
		_, err = m.call(ctx, "bootout", target)
	}
	return err
}
