package block

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	start = time.Date(2027, 1, 2, 20, 0, 0, 0, time.UTC)
	evil  = netip.MustParsePrefix("203.0.113.5/32")
)

type fake struct {
	blocked map[netip.Prefix]bool
	fail    bool
}

func (target *fake) Block(_ context.Context, client netip.Prefix) (string, error) {
	if target.fail {
		return "", errors.New("down")
	}
	target.blocked[client] = true
	return "id", nil
}

func (target *fake) Unblock(_ context.Context, client netip.Prefix, _ string) error {
	if target.fail {
		return errors.New("down")
	}
	delete(target.blocked, client)
	return nil
}

func TestBlocksEndAndGrow(t *testing.T) {
	ctx, target := context.Background(), &fake{blocked: map[netip.Prefix]bool{}}
	list := &List{Path: filepath.Join(t.TempDir(), "x", "guard.json"), Target: target, Limit: 2}
	now := start
	for _, want := range []time.Duration{time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 16 * time.Hour, 24 * time.Hour, 24 * time.Hour} {
		entry, err := list.Block(ctx, evil, []string{"r"}, now, time.Hour)
		if err != nil || entry.Until.Sub(now) != want || !target.blocked[evil] {
			t.Fatalf("want %s, got %+v %v", want, entry, err)
		}
		if lifted, _ := list.Expire(ctx, entry.Until.Add(-time.Second)); len(lifted) != 0 {
			t.Fatal("lifted too early")
		}
		if lifted, err := list.Expire(ctx, entry.Until); len(lifted) != 1 || err != nil || target.blocked[evil] {
			t.Fatalf("not lifted: %v %v", lifted, err)
		}
		now = entry.Until
	}
}

func TestFailuresKeepTheListRight(t *testing.T) {
	ctx, target := context.Background(), &fake{blocked: map[netip.Prefix]bool{}, fail: true}
	list := &List{Path: filepath.Join(t.TempDir(), "guard.json"), Target: target, Limit: 1}
	if _, err := list.Block(ctx, evil, nil, start, time.Hour); err == nil {
		t.Fatal("no error")
	}
	if active, _ := list.Active(); len(active) != 0 {
		t.Fatalf("a block that failed is in the list: %v", active)
	}
	target.fail = false
	if _, err := list.Block(ctx, evil, nil, start, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := list.Block(ctx, netip.MustParsePrefix("203.0.113.6/32"), nil, start, time.Hour); !errors.Is(err, ErrFull) {
		t.Fatalf("over the limit: %v", err)
	}
	target.fail = true
	if _, err := list.Expire(ctx, start.Add(2*time.Hour)); err == nil {
		t.Fatal("no error")
	}
	if active, _ := list.Active(); len(active) != 1 {
		t.Fatal("a block that could not be lifted was forgotten")
	}
}

func TestBrokenFileIsNotOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.json")
	os.WriteFile(path, []byte("{broken"), 0o600)
	if _, err := (&List{Path: path}).Active(); err == nil {
		t.Fatal("no error")
	}
	if raw, _ := os.ReadFile(path); string(raw) != "{broken" {
		t.Fatalf("now it is %q", raw)
	}
}

func TestJudgementsPerDay(t *testing.T) {
	list := &List{Path: filepath.Join(t.TempDir(), "guard.json")}
	for _, step := range []struct {
		now  time.Time
		want bool
	}{{start, true}, {start, true}, {start, false}, {start.Add(24 * time.Hour), true}} {
		if got, err := list.TakeJudgement(step.now, 2); got != step.want || err != nil {
			t.Fatalf("%v: %v %v", step, got, err)
		}
	}
}

func TestGuardrail(t *testing.T) {
	rail := Guardrail{Allow: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/28")}}
	for address, protected := range map[string]bool{
		"203.0.113.5/32": true, "203.0.113.50/32": false, "127.0.0.1/32": true, "192.168.1.4/32": true, "172.20.0.1/32": true, "::/64": true,
		"172.70.1.1/32": true, "162.158.3.4/32": true, "2606:4700:1:2::/64": true, "104.28.3.4/32": false, "2001:db8::/64": false,
	} {
		if got := rail.Protects(netip.MustParsePrefix(address)); (got != "") != protected {
			t.Errorf("%s: %q", address, got)
		}
	}
	if (Guardrail{Private: true}).Protects(netip.MustParsePrefix("192.168.1.4/32")) != "" {
		t.Error("the setting for a test at home does not work")
	}
}

func TestNginx(t *testing.T) {
	ctx, folder := context.Background(), t.TempDir()
	nginx := Nginx{File: filepath.Join(folder, "deny.conf"), Reload: "echo x >> " + filepath.Join(folder, "reloads")}
	if err := nginx.Prepare(); err != nil {
		t.Fatal(err)
	}
	six := netip.MustParsePrefix("2001:db8::/64")
	for _, step := range []error{first(nginx.Block(ctx, evil)), first(nginx.Block(ctx, evil)), first(nginx.Block(ctx, six)), nginx.Unblock(ctx, evil, "")} {
		if step != nil {
			t.Fatal(step)
		}
	}
	if raw, _ := os.ReadFile(nginx.File); string(raw) != nginxHead+"deny 2001:db8::/64;\n" {
		t.Errorf("got %q", raw)
	}
	if raw, _ := os.ReadFile(filepath.Join(folder, "reloads")); strings.Count(string(raw), "x") != 4 {
		t.Errorf("reloads: %q", raw)
	}
	os.WriteFile(nginx.File, []byte("server {}"), 0o644)
	if _, err := nginx.Block(ctx, evil); err == nil {
		t.Error("a file of somebody else was changed")
	}
}

func first(_ string, err error) error { return err }

// cloud is a small copy of the part of Cloudflare that is used.
func cloud(t *testing.T) (*Cloudflare, map[string]rule) {
	rules, count := map[string]rule{"human": {ID: "human", Mode: "block", Notes: "by hand"}}, 0
	var lock sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		defer lock.Unlock()
		reply := func(status int, result any, message string) {
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(map[string]any{"success": status < 300, "result": result, "errors": []map[string]string{{"message": message}}})
		}
		const path = "/zones/0123456789abcdef0123456789abcdef/firewall/access_rules/rules"
		if r.Header.Get("Authorization") != "Bearer secret" || !strings.HasPrefix(r.URL.Path, path) {
			reply(403, nil, "no")
			return
		}
		id := strings.TrimPrefix(r.URL.Path, path+"/")
		switch r.Method {
		case "POST":
			var wanted rule
			json.NewDecoder(r.Body).Decode(&wanted)
			for _, old := range rules {
				if old.Configuration == wanted.Configuration {
					reply(400, nil, "duplicate")
					return
				}
			}
			count++
			wanted.ID = string(rune('a' + count))
			rules[wanted.ID] = wanted
			reply(200, wanted, "")
		case "GET":
			found := []rule{}
			for _, old := range rules {
				found = append(found, old)
			}
			reply(200, found, "")
		case "DELETE":
			if _, ok := rules[id]; !ok {
				reply(404, nil, "gone")
				return
			}
			delete(rules, id)
			reply(200, map[string]string{"id": id}, "")
		}
	}))
	t.Cleanup(server.Close)
	cloudflare, err := NewCloudflare("secret", "0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	cloudflare.base = server.URL

	return cloudflare, rules
}

func TestCloudflare(t *testing.T) {
	ctx := context.Background()
	cloudflare, rules := cloud(t)
	id, err := cloudflare.Block(ctx, evil)
	if err != nil || rules[id].Configuration.Target != "ip" || rules[id].Configuration.Value != "203.0.113.5" || rules[id].Mode != "block" {
		t.Fatalf("%v %+v", err, rules)
	}
	if again, err := cloudflare.Block(ctx, evil); err != nil || again != id {
		t.Errorf("a rule from before a crash: %q %v", again, err)
	}
	if err := cloudflare.Unblock(ctx, evil, ""); err != nil || len(rules) != 1 {
		t.Errorf("without an id: %v %v", err, rules)
	}
	if err := cloudflare.Unblock(ctx, evil, id); err != nil {
		t.Errorf("already gone: %v", err)
	}
	id, err = cloudflare.Block(ctx, netip.MustParsePrefix("2001:db8::/64"))
	if err != nil || rules[id].Configuration.Target != "ip_range" || rules[id].Configuration.Value != "2001:db8::/64" {
		t.Errorf("%v %+v", err, rules[id])
	}
	if _, ok := rules["human"]; !ok {
		t.Error("a rule of a person was removed")
	}
	cloudflare.token = "wrong"
	if err := cloudflare.Check(ctx); err == nil || strings.Contains(err.Error(), "wrong") {
		t.Errorf("a wrong token: %v", err)
	}
	if _, err := NewCloudflare("secret", "../accounts"); err == nil {
		t.Error("a wrong zone was taken")
	}
}
