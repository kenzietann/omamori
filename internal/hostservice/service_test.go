package hostservice

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The fake manager models only the native commands we issue; an unexpected
// command fails the test and no job is registered on the machine running CI.
type fakeSupervisor struct {
	t                        *testing.T
	calls                    []string
	loaded, running, enabled bool
	fail                     string
}

func (s *fakeSupervisor) command(_ context.Context, path string, args ...string) (string, error) {
	s.t.Helper()
	args = append([]string(nil), args...)
	if args[0] == "--user" {
		args = args[1:]
	}
	cmd := strings.Join(args, " ")
	s.calls = append(s.calls, cmd)
	if cmd == s.fail {
		return "", errors.New("injected manager failure")
	}
	switch filepath.Base(path) {
	case "systemctl":
		switch args[0] {
		case "show":
			if len(args) == 2 {
				return "Version=254\n", nil
			}
			state, sub, enabled := "inactive", "dead", "disabled"
			if s.running {
				state, sub = "active", "running"
			}
			if s.enabled {
				enabled = "enabled"
			}
			return "ActiveState=" + state + "\nSubState=" + sub + "\nUnitFileState=" + enabled + "\nLoadState=loaded\n", nil
		case "daemon-reload":
		case "enable":
			s.enabled = true
		case "start", "restart":
			s.running = true
		case "disable":
			s.enabled = false
			s.running = false
		default:
			s.t.Fatalf("unexpected command %s %v", path, args)
		}
	case "launchctl":
		switch args[0] {
		case "print-disabled":
			state := "disabled"
			if s.enabled {
				state = "enabled"
			}
			return "disabled services = {\n \"" + macName + "\" => " + state + "\n}", nil
		case "print":
			if !s.loaded {
				return "Could not find service in domain", errors.New("exit status 113")
			}
			if s.running {
				return "state = running", nil
			}
			return "state = waiting", nil
		case "bootstrap":
			if s.loaded {
				s.t.Fatal("bootstrapping an already loaded job")
			}
			s.loaded, s.running = true, true
		case "bootout":
			s.loaded, s.running = false, false
		case "enable":
			s.enabled = true
		case "disable":
			s.enabled = false
		case "kickstart":
			if !s.loaded {
				s.t.Fatal("kickstart of unloaded job")
			}
			s.running = true
		default:
			s.t.Fatalf("unexpected command %s %v", path, args)
		}
	default:
		s.t.Fatalf("unexpected manager %s", path)
	}
	return "", nil
}

func fixture(t *testing.T, platform string) (*Manager, *fakeSupervisor) {
	t.Helper()
	home := t.TempDir()
	src := filepath.Join(t.TempDir(), "dev")
	if err := os.WriteFile(src, []byte("synthetic test executable"), 0755); err != nil {
		t.Fatal(err)
	}
	m, err := newManager(platform, "user", home, "analyst", "501", "", src)
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSupervisor{t: t}
	m.run = s.command
	return m, s
}

func TestLifecycleBothSupervisors(t *testing.T) {
	for _, platform := range []string{"linux", "darwin"} {
		t.Run(platform, func(t *testing.T) {
			m, s := fixture(t, platform)
			ctx := t.Context()
			st, err := m.Status(ctx)
			if err != nil || st.Installed || len(s.calls) != 0 {
				t.Fatal(st, err)
			}
			if _, err := os.Stat(filepath.Dir(m.Layout.Binary)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("status created a service path")
			}
			apply := func(action string) {
				t.Helper()
				if err := m.Apply(ctx, action, nil); err != nil {
					t.Fatal(action, err)
				}
			}
			check := func(installed, running, enabled bool) {
				t.Helper()
				st, err := m.Status(ctx)
				if err != nil || st.Installed != installed || st.Running != running || st.Enabled != enabled || st.Database != m.Layout.Database {
					t.Fatal(st, err, s.calls)
				}
			}
			apply("install")
			check(true, true, true)
			got, err := os.ReadFile(m.Layout.Binary)
			if err != nil || string(got) != "synthetic test executable" {
				t.Fatal(string(got), err)
			}
			meta, _, err := m.installed()
			if err != nil || meta.Owner != "analyst" || meta.UID != "501" || meta.Database != m.Layout.Database {
				t.Fatal(meta, err)
			}
			if err := os.WriteFile(m.source, []byte("new executable"), 0755); err != nil {
				t.Fatal(err)
			}
			apply("install")
			got, err = os.ReadFile(m.Layout.Binary)
			if err != nil || string(got) != "new executable" {
				t.Fatal(string(got), err)
			}
			apply("stop")
			check(true, false, false)
			apply("stop")
			apply("start")
			check(true, true, true)
			if err := os.MkdirAll(filepath.Dir(m.Layout.Database), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(m.Layout.Database, []byte("existing evidence"), 0600); err != nil {
				t.Fatal(err)
			}
			apply("uninstall")
			check(false, false, false)
			apply("uninstall")
			if _, err := os.Stat(m.Layout.Binary); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("owned executable retained", err)
			}
			got, err = os.ReadFile(m.Layout.Database)
			if err != nil || string(got) != "existing evidence" {
				t.Fatal("evidence changed")
			}
		})
	}
}

func TestRecoverManagerFailureAndProtectUnmanagedFiles(t *testing.T) {
	m, s := fixture(t, "linux")
	s.fail = "restart " + linuxName
	if err := m.Apply(t.Context(), "install", nil); err == nil {
		t.Fatal("restart failure hidden")
	}
	s.fail = ""
	if err := m.Apply(t.Context(), "install", nil); err != nil || !s.running {
		t.Fatal(err, s.calls)
	}
	if err := os.WriteFile(m.Layout.Unit, []byte("# another application"), 0644); err != nil {
		t.Fatal(err)
	}
	n := len(s.calls)
	for _, op := range []string{"install", "start", "stop", "uninstall"} {
		if err := m.Apply(t.Context(), op, nil); err == nil {
			t.Fatal("operated on unmanaged unit", op)
		}
	}
	data, err := os.ReadFile(m.Layout.Unit)
	if err != nil || string(data) != "# another application" || len(s.calls) != n {
		t.Fatal(string(data), err, s.calls)
	}
	if err := os.Remove(m.Layout.Unit); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(t.Context(), "install", nil); err == nil || !strings.Contains(err.Error(), "occupied") {
		t.Fatal("unmanaged executable replaced", err)
	}
}

func TestScopeBoundaryAndQuotedDefinitions(t *testing.T) {
	p := `/data/path with $HOME 100% "quoted" & <alpha>\cases.db`
	for _, platform := range []string{"darwin", "linux"} {
		m, err := newManager(platform, "system", "/Users/test", "analyst", "501", p, "/source")
		if err != nil {
			t.Fatal(err)
		}
		m.journalGroup = true
		data, err := m.definition()
		if err != nil {
			t.Fatal(err)
		}
		switch platform {
		case "darwin":
			type plist struct {
				Values []string `xml:"dict>array>string"`
			}
			var x plist
			if err := xml.Unmarshal(data, &x); err != nil || !reflect.DeepEqual(x.Values, []string{m.Layout.Binary, "siem", "collect", "--db", p}) {
				t.Fatal(x, err)
			}
			if runtime.GOOS == "darwin" {
				cmd := exec.Command("/usr/bin/plutil", "-lint", "-")
				cmd.Stdin = bytes.NewReader(data)
				if b, err := cmd.CombinedOutput(); err != nil {
					t.Fatal(err, string(b))
				}
			}
			if !strings.Contains(string(data), "<key>UserName</key><string>analyst</string>") {
				t.Fatal("incorrect service owner")
			}
		case "linux":
			for _, want := range []string{`$$HOME 100%% \"quoted\" & <alpha>\\cases.db`, "WantedBy=multi-user.target", "User=501", "SupplementaryGroups=systemd-journal"} {
				if !strings.Contains(string(data), want) {
					t.Fatal(string(data))
				}
			}
		}
		if err := m.Apply(t.Context(), "install", nil); err == nil || !strings.Contains(err.Error(), "administrator") {
			t.Fatal(err)
		}
	}
	for _, target := range []string{"relative", "/tmp/\nbad", "/", "/tmp/db?mode=1"} {
		if _, err := newManager("linux", "user", "/Users/test", "analyst", "501", target, "/source"); err == nil {
			t.Fatal(target)
		}
	}
	if err := trustedParents(t.TempDir()); err == nil {
		t.Fatal("untrusted directory allowed for privileged installation")
	}
}

func TestIncompleteInstallationCanBeRepaired(t *testing.T) {
	m, s := fixture(t, "linux")
	ctx := t.Context()
	if err := m.Apply(ctx, "install", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(ctx, "stop", nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(m.Layout.Binary); err != nil {
		t.Fatal(err)
	}
	st, err := m.Status(ctx)
	if err != nil || !st.Installed || st.State != "incomplete" || !strings.Contains(st.Detail, "install") {
		t.Fatal(st, err)
	}
	if err := m.Apply(ctx, "start", nil); err == nil || s.enabled {
		t.Fatal("missing binary enabled", err)
	}
	if err := m.Apply(ctx, "install", nil); err != nil {
		t.Fatal(err)
	}
	if st, err := m.Status(ctx); err != nil || !st.Running {
		t.Fatal(st, err)
	}
}

func TestParallelServiceControlsCannotInterleave(t *testing.T) {
	m, s := fixture(t, "linux")
	entered, release := make(chan struct{}), make(chan struct{})
	m.run = func(ctx context.Context, p string, args ...string) (string, error) {
		if args[len(args)-1] == "daemon-reload" {
			close(entered)
			<-release
		}
		return s.command(ctx, p, args...)
	}
	done := make(chan error, 1)
	go func() { done <- m.Apply(t.Context(), "install", nil) }()
	<-entered
	if err := m.Apply(t.Context(), "install", nil); err == nil || !strings.Contains(err.Error(), "in progress") {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestAutomaticDiscoveryChecksTheOpenedDefinition(t *testing.T) {
	m, _ := fixture(t, "darwin")
	data, err := m.definition()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(m.Layout.Unit), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.Layout.Unit, data, 0600); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	meta, _, err := m.readDefinition(&uid)
	if err != nil || meta.Database != m.Layout.Database {
		t.Fatal(meta, err)
	}
	other := uid + 1
	if _, _, err := m.readDefinition(&other); err == nil {
		t.Fatal("foreign-owned definition selected")
	}
	if err := os.Chmod(m.Layout.Unit, 0666); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.readDefinition(&uid); err == nil {
		t.Fatal("shared-writable definition selected")
	}
}

func TestSwitchingScopesDetectsAnActivePeerOnTheSameStore(t *testing.T) {
	m, _ := fixture(t, "darwin")
	peer, _ := fixture(t, "darwin")
	uid := strconv.Itoa(os.Geteuid())
	m.uid, peer.uid = uid, uid
	peer.Layout.Database = m.Layout.Database
	if err := peer.Apply(t.Context(), "install", nil); err != nil {
		t.Fatal(err)
	}
	m.peer = peer
	if err := m.checkPeer(t.Context()); err == nil || !strings.Contains(err.Error(), "switching scopes") {
		t.Fatal(err)
	}
	m.Layout.Database = filepath.Join(t.TempDir(), "other.sqlite")
	if err := m.checkPeer(t.Context()); err != nil {
		t.Fatal("different database blocked", err)
	}
	m.Layout.Database = peer.Layout.Database
	if err := peer.Apply(t.Context(), "stop", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.checkPeer(t.Context()); err != nil {
		t.Fatal("disabled peer blocked", err)
	}
}

func TestLaunchdUpgradeWaitsForRemovalAndRetriesTransientBootstrap(t *testing.T) {
	m, s := fixture(t, "darwin")
	s.enabled, s.loaded, s.running = true, true, true
	afterBootout, oldVisible, bootstrap := false, 0, 0
	m.run = func(ctx context.Context, path string, args ...string) (string, error) {
		switch args[0] {
		case "bootout":
			afterBootout = true
		case "print":
			if afterBootout && oldVisible < 2 {
				oldVisible++
				return "state = terminating", nil
			}
		case "bootstrap":
			bootstrap++
			if bootstrap == 1 {
				return "Bootstrap failed: 5: Input/output error", errors.New("fixture EIO")
			}
		}
		return s.command(ctx, path, args...)
	}
	if err := m.activate(t.Context(), true); err != nil || bootstrap != 2 || !s.loaded || !s.running {
		t.Fatal(err, bootstrap, s.loaded, s.running)
	}
}
func TestLaunchdBootstrapAlreadyRegisteredOrCancelled(t *testing.T) {
	for _, mode := range []string{"registered", "cancel", "unrelated"} {
		t.Run(mode, func(t *testing.T) {
			m, s := fixture(t, "darwin")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			n := 0
			m.run = func(ctx context.Context, path string, args ...string) (string, error) {
				if args[0] == "bootstrap" {
					n++
					switch mode {
					case "registered":
						s.loaded, s.running = true, true
					case "cancel":
						cancel()
					case "unrelated":
						return "Bootstrap failed: 125:", errors.New("fixture other error")
					}
					return "", syscall.EIO
				}
				return s.command(ctx, path, args...)
			}
			err := m.activate(ctx, false)
			if n != 1 || mode == "registered" && err != nil || mode == "cancel" && !errors.Is(err, context.Canceled) || mode == "unrelated" && err == nil {
				t.Fatal(mode, n, err)
			}
		})
	}
}

func TestSystemServiceDirectoriesUnderRestrictiveUmask(t *testing.T) {
	umask := syscall.Umask(0077)
	defer syscall.Umask(umask)
	root := t.TempDir()
	dir := filepath.Join(root, "omamori-siem", "bin")
	if err := makeServiceDirectories(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Dir(dir), dir} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0755 {
			t.Fatal(path, info, err)
		}
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := repairManagedTraversal(dir); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Dir(dir), dir} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0711 {
			t.Fatal(path, info, err)
		}
	}
	if info, err := os.Stat(root); err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("managed repair changed the parent directory", info, err)
	}
}

func TestInstallReportsFailedServiceAfterActivation(t *testing.T) {
	m, fake := fixture(t, "linux")
	m.run = func(ctx context.Context, path string, args ...string) (string, error) {
		if len(args) > 2 && args[1] == "show" && args[2] == linuxName {
			return "ActiveState=activating\nSubState=auto-restart\nUnitFileState=enabled\nLoadState=loaded\n", nil
		}
		return fake.command(ctx, path, args...)
	}
	err := m.Apply(t.Context(), "install", nil)
	if err == nil || !strings.Contains(err.Error(), "did not stay running") {
		t.Fatal("supervisor's restart loop reported as a successful install", err)
	}
}
