package watchconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const genericNotice = "A security observation needs review. Open the Omamori AI monitor inbox."
const hookFile = "notification-hook.json"

type hook struct {
	URL      string `json:"url"`
	Revision string `json:"revision"`
	Store    string `json:"store"`
}

func WebhookHost(raw string) (string, error) {
	if len(raw) > 4096 || raw != strings.TrimSpace(raw) {
		return "", errors.New("enter one HTTPS webhook URL")
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") || u.Hostname() == "" || strings.IndexFunc(u.Host, func(r rune) bool { return r <= 32 || r >= 127 }) >= 0 {
		return "", errors.New("enter an HTTPS webhook with a hostname and no embedded user/password or fragment")
	}
	return u.Host, nil
}
func readHook(dir *os.Root, db string) (hook, error) {
	data, err := readPrivate(dir, hookFile, 8192)
	if err != nil {
		return hook{}, err
	}
	defer clear(data)
	var h hook
	if decode(data, &h) != nil || len(h.Revision) != 32 || h.Store != db {
		return hook{}, ErrPrivate
	}
	if _, err := WebhookHost(h.URL); err != nil {
		return hook{}, ErrPrivate
	}
	return h, nil
}

// SetWebhook is used after the operator confirms the displayed destination host.
func SetWebhook(path, raw string) error {
	if _, err := WebhookHost(raw); err != nil {
		return err
	}
	db, err := dbFile(path)
	if err != nil {
		return err
	}
	dir, err := openPrivate(db, true)
	if err != nil {
		return err
	}
	defer dir.Close()
	unlock, err := lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	db, err = dbFile(path)
	if err != nil {
		return err
	}
	rev, err := nonce()
	if err != nil {
		return err
	}
	data, err := json.Marshal(hook{URL: raw, Revision: rev, Store: db})
	if err != nil {
		return ErrPrivate
	}
	defer clear(data)
	return atomicWrite(dir, hookFile, data)
}
func ForgetWebhook(path string) error {
	db, err := dbFile(path)
	if err != nil {
		return err
	}
	dir, err := openPrivate(db, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	unlock, err := lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	if err := dir.Remove(hookFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrPrivate
	}
	return syncDirectory(dir)
}

// Notify submits a generic notice to the local graphical session. Submission
// acknowledges the OS call, not that a human saw or read the notification.
func Notify(ctx context.Context) string {
	bus := localSessionBus()
	path, args := desktopCommand(runtime.GOOS, bus)
	if path == "" {
		return "unavailable"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = time.Second
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	for _, name := range []string{"HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"} {
		if value, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	if runtime.GOOS == "linux" {
		cmd.Env = append(cmd.Env, "DBUS_SESSION_BUS_ADDRESS="+bus)
	}
	if err := cmd.Run(); err != nil {
		return "failed"
	}
	return "submitted"
}

// Boot services can run as a logged-in user without inheriting their GUI
// environment. Use their own Unix session bus if it is available.
func localSessionBus() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if bus := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); strings.HasPrefix(bus, "unix:") && !strings.Contains(bus, ";") {
		return bus
	}
	socket := filepath.Join("/run/user", strconv.Itoa(os.Geteuid()), "bus")
	st, err := os.Lstat(socket)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return ""
	}
	native, ok := st.Sys().(*syscall.Stat_t)
	if !ok || native.Uid != uint32(os.Geteuid()) {
		return ""
	}
	return "unix:path=" + socket
}

func desktopCommand(goos, bus string) (string, []string) {
	switch goos {
	case "darwin":
		info, err := os.Stat("/dev/console")
		if err != nil {
			return "", nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid == 0 || st.Uid != uint32(os.Geteuid()) {
			return "", nil
		}
		return "/usr/bin/osascript", []string{"-e", `display notification "` + genericNotice + `" with title "Omamori"`}
	case "linux":
		if bus == "" {
			return "", nil
		}
		for _, path := range []string{"/usr/bin/notify-send", "/bin/notify-send"} {
			if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
				return path, []string{"--app-name=Omamori", "Omamori", genericNotice}
			}
		}
		if info, err := os.Stat("/usr/bin/gdbus"); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return "/usr/bin/gdbus", []string{"call", "--session", "--dest", "org.freedesktop.Notifications", "--object-path", "/org/freedesktop/Notifications", "--method", "org.freedesktop.Notifications.Notify", "Omamori", "0", "", "Omamori", genericNotice, "[]", "{}", "8000"}
		}
	}
	return "", nil
}

// Deliver sends at most one attempt per configured channel. The inbox owns the
// full notice; neither the event body nor the AI assessment enters a desktop or webhook payload.
func Deliver(ctx context.Context, path string, s Settings, count int, level string) string {
	return deliver(ctx, path, s, count, level, Notify, hookClient)
}

func deliver(ctx context.Context, path string, s Settings, count int, level string, desktop func(context.Context) string, client *http.Client) string {
	if ctx.Err() != nil {
		return "inbox only (cancelled)"
	}
	current, err := Load(path)
	if err != nil || current != s {
		return "inbox only (settings changed)"
	}
	var states []string
	if s.Desktop {
		states = append(states, "desktop "+desktop(ctx))
	}
	if s.WebhookHost != "" {
		states = append(states, "webhook "+sendHook(ctx, path, s, count, level, client))
	}
	if len(states) == 0 {
		return "inbox only"
	}
	return strings.Join(states, "; ")
}
func sendHook(ctx context.Context, path string, s Settings, count int, level string, client *http.Client) string {
	db, err := dbFile(path)
	if err != nil {
		return "unavailable"
	}
	dir, err := openPrivate(db, false)
	if err != nil {
		return "unavailable"
	}
	defer dir.Close()
	h, err := readHook(dir, db)
	if err != nil || h.Revision != s.WebhookRevision {
		return "unavailable"
	}
	host, err := WebhookHost(h.URL)
	if err != nil || host != s.WebhookHost {
		return "unavailable"
	}
	if !slices.Contains([]string{"informational", "low", "medium", "high", "critical"}, level) {
		level = "unrated"
	}
	body, _ := json.Marshal(struct {
		Product  string `json:"product"`
		Event    string `json:"event"`
		Count    int    `json:"count"`
		Severity string `json:"severity"`
	}{"Omamori", "security_notice", max(count, 0), level})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return "failed"
	}
	req.Header.Set("Content-Type", "application/json")
	// A local desktop submission may have taken time. Recheck the grant
	// before the separate webhook hop and cancel a slow request on revocation.
	current, e := Load(path)
	if e != nil || s != current || ctx.Err() != nil {
		return "skipped (settings changed)"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		tick := time.NewTicker(150 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				current, err := Load(path)
				if err != nil || current != s {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-joined }()
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return "unconfirmed"
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "failed"
	}
	return "submitted"
}
