package detect

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/accesslog"
)

var start = time.Date(2027, 1, 2, 20, 0, 0, 0, time.UTC)

// play sends requests, one each pause, and returns the best finding and the request that reached BlockAt.
func play(detector *Detector, pause time.Duration, requests ...accesslog.Request) (best Finding, blocked int) {
	for at, request := range requests {
		request.Address = netip.MustParseAddr("203.0.113.5")
		request.Time = start.Add(time.Duration(at) * pause)
		if request.Method == "" {
			request.Method = "GET"
		}
		if request.Status == 0 {
			request.Status = 200
		}
		if finding := detector.Add(request); finding != nil {
			best = *finding
			if blocked == 0 && finding.Score >= BlockAt {
				blocked = at + 1
			}
		}
	}

	return best, blocked
}

func targets(list ...string) []accesslog.Request {
	out := make([]accesslog.Request, len(list))
	for at, target := range list {
		out[at].Target = target
	}

	return out
}

func TestTrapBlocksAtOnce(t *testing.T) {
	for _, target := range []string{"/hidden/x1", "/hidden/x1/", "/hidden/x1?a=b", "/HIDDEN/%78%31"} {
		if _, blocked := play(New([]string{"/hidden/x1"}), time.Second, targets("/", target)...); blocked != 2 {
			t.Errorf("%s: blocked at %d", target, blocked)
		}
	}
	if best, _ := play(New([]string{"/hidden/x1"}), time.Second, targets("/", "/hidden", "/hidden/x12", "/a/hidden/x1")...); best.Score != 0 {
		t.Errorf("a page beside the trap has %d points", best.Score)
	}
}

func TestAttacksAreSeen(t *testing.T) {
	for _, target := range []string{
		"/p?id=1%20UNION%20SELECT%20a%20FROM%20b", "/p?id=1+union+all+select+1", "/p?id=1'%20OR%20'1'='1", "/p?id=1%2527%2520or%25201%253D1",
		"/p?id=1;%20sleep(5)", "/p?q=%3Cscript%3Ealert(1)", "/p?q=<img src=x onerror=alert(1)>", "/f?n=../../etc/passwd", "/f/..%2f..%2f..%2fwin.ini",
		"/admin/..;/x", "/p?c=;id", "/p?c=$(whoami)", "/p?q={{7*7}}", "/p?q=${jndi:ldap://x/a}", "/p?url=http://169.254.169.254/latest",
	} {
		if best, _ := play(New(nil), time.Second, targets(target)...); best.Score < 50 {
			t.Errorf("%s has %d points", target, best.Score)
		}
	}
	for _, target := range []string{"/.env", "/app/.env.production", "/.git/config", "/wp-login.php", "/actuator/heapdump", "/phpmyadmin/", "/backup.zip"} {
		if best, _ := play(New(nil), time.Second, targets(target)...); best.Score != 50 {
			t.Errorf("%s has %d points", target, best.Score)
		}
	}
}

func TestNormalUseHasNoPoints(t *testing.T) {
	use := targets("/", "/search?q=select+a+union+jack", "/search?q=O'Brien and sons", "/search?q=rock+%26+roll+or+jazz", "/u/o'neil", "/search?q=5+%3E+3", "/docs/git", "/environment",
		"/blog/what-is-.env", "/api/a/../b", "/search?q=cat;+dog", "/callback?next=https://example.com/x", "/search?q=price+100%25", "/files/report (1).pdf", "/search?q=script", "/.well-known/security.txt", "/backup", "/info")
	if best, _ := play(New(nil), time.Second, use...); best.Score != 0 {
		t.Errorf("normal use has %d points: %+v", best.Score, best.Signals)
	}
	// An open tab that asks for the same few things all day, and one that renews an old token again and again.
	var tab []accesslog.Request
	for range 3000 {
		tab = append(tab, accesslog.Request{Target: "/api/cart"}, accesslog.Request{Method: "POST", Target: "/auth/refresh", Status: 401})
	}
	if best, _ := play(New(nil), 10*time.Second, tab...); best.Score != 0 {
		t.Errorf("an open tab has %d points: %+v", best.Score, best.Signals)
	}
}

func TestGuessing(t *testing.T) {
	words := func(count, status int) []accesslog.Request {
		out := make([]accesslog.Request, count)
		for at := range out {
			out[at] = accesslog.Request{Target: fmt.Sprintf("/w%d", at), Status: status, Bytes: 1400}
		}
		return out
	}
	for _, pause := range []time.Duration{50 * time.Millisecond, time.Minute} { // a flood, and one a minute
		if _, blocked := play(New(nil), pause, words(80, 404)...); blocked == 0 || blocked > 56 {
			t.Errorf("one each %s: blocked at %d", pause, blocked)
		}
	}
	// A single-page app answers 200 to everything: unclear, never enough for a block.
	best, blocked := play(New(nil), time.Second, words(250, 200)...)
	if best.Score != weakLimit || blocked != 0 {
		t.Errorf("same answers: %d points, blocked at %d", best.Score, blocked)
	}
}

func TestWeakSignalsNeverBlock(t *testing.T) {
	var all []accesslog.Request
	for at := range 400 {
		all = append(all, accesslog.Request{Target: fmt.Sprintf("/w%d", at), Bytes: 900, UserAgent: "sqlmap/1.9"})
	}
	if best, blocked := play(New(nil), time.Second, all...); blocked != 0 || best.Score >= BlockAt {
		t.Errorf("weak signals blocked at %d with %d points", blocked, best.Score)
	}
}

func TestLogins(t *testing.T) {
	refused := make([]accesslog.Request, 40)
	for at := range refused {
		refused[at] = accesslog.Request{Method: "POST", Target: "/api/auth/login", Status: 401}
	}
	if best, _ := play(New(nil), 5*time.Second, refused[:9]...); best.Score != 0 {
		t.Errorf("nine refused sign-ins have %d points", best.Score)
	}
	if _, blocked := play(New(nil), 5*time.Second, refused...); blocked != 30 {
		t.Errorf("password guessing was blocked at %d", blocked)
	}
}

func TestBrokenRequestsAreOnlyWatched(t *testing.T) {
	broken := make([]accesslog.Request, 300)
	for at := range broken {
		broken[at] = accesslog.Request{Target: "/api/markets", Status: 400}
	}
	if best, blocked := play(New(nil), time.Second, broken[:20]...); best.Score != 0 || blocked != 0 {
		t.Errorf("twenty have %d points", best.Score)
	}
	if best, blocked := play(New(nil), time.Second, broken...); best.Score != 40 || blocked != 0 {
		t.Errorf("%d points, blocked at %d", best.Score, blocked)
	}
}

func TestPointsEnd(t *testing.T) {
	detector := New(nil)
	if best, blocked := play(detector, 7*time.Hour, targets("/.env", "/.git/config", "/wp-login.php")...); blocked != 0 || best.Score != 50 {
		t.Errorf("points from hours ago still count: %d", best.Score)
	}
}

func TestIPv6NetworkIsOneClient(t *testing.T) {
	detector := New(nil)
	detector.Add(accesslog.Request{Address: netip.MustParseAddr("2001:db8::1"), Time: start, Target: "/.env"})
	finding := detector.Add(accesslog.Request{Address: netip.MustParseAddr("2001:db8::beef:2"), Time: start, Target: "/.git/config"})
	if finding == nil || finding.Score != 100 || finding.Client.String() != "2001:db8::/64" {
		t.Errorf("got %+v", finding)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	detector := New(nil)
	for at := range maxClients * 2 {
		detector.Add(accesslog.Request{Address: netip.AddrFrom4([4]byte{100, byte(at >> 16), byte(at >> 8), byte(at)}), Time: start, Target: "/"})
	}
	if detector.Clients() != maxClients {
		t.Errorf("%d clients", detector.Clients())
	}
	// One client cannot fill the memory with new signals either.
	for at := range 500 {
		detector.Add(accesslog.Request{Address: netip.MustParseAddr("203.0.113.5"), Time: start, Target: fmt.Sprintf("/%d/.env", at)})
	}
	if count := len(detector.client(Key(netip.MustParseAddr("203.0.113.5"))).signals); count > 70 {
		t.Errorf("%d signals", count)
	}
}

func TestDetailIsSafeToPrint(t *testing.T) {
	best, _ := play(New(nil), time.Second, targets("/.git/%1b[2J%0aBLOCKED%20nobody"+strings.Repeat("x", 500))...)
	if len(best.Signals) == 0 || strings.ContainsAny(best.Signals[0].Detail, "\x1b\n") || len(best.Signals[0].Detail) > 150 {
		t.Errorf("got %+v", best.Signals)
	}
}
