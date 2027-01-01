package guard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/block"
	"github.com/kenzietann/omamori/internal/detect"
	"github.com/kenzietann/omamori/internal/judge"
)

type recorder struct {
	lock  sync.Mutex
	calls []string
	fail  int
}

func (target *recorder) Block(_ context.Context, client netip.Prefix) (string, error) {
	target.lock.Lock()
	defer target.lock.Unlock()
	if target.fail > 0 {
		target.fail--
		return "", errors.New("down")
	}
	target.calls = append(target.calls, "block "+block.Name(client))
	return "", nil
}

func (target *recorder) Unblock(context.Context, netip.Prefix, string) error { return nil }

type fixed string

func (answer fixed) Ask(context.Context, detect.Finding) (judge.Verdict, error) {
	if answer == "" {
		return judge.Verdict{}, errors.New("down")
	}
	return judge.Verdict{Verdict: string(answer), Reason: "because"}, nil
}

func line(address, target string) string {
	return fmt.Sprintf(`{"address":"%s","method":"GET","path":"%s","status":200,"bytes":10}`, address, target)
}

// play runs a guard over the lines and returns what it printed. wait leaves time for a judge.
func play(t *testing.T, change func(*Guard), wait time.Duration, texts ...string) (string, *recorder) {
	t.Helper()
	target, out := &recorder{}, &bytes.Buffer{}
	guard := &Guard{
		Detector: detect.New([]string{"/trap"}), List: &block.List{Path: filepath.Join(t.TempDir(), "guard.json"), Target: target, Limit: 10},
		Live: true, Duration: time.Hour, PerDay: 5, Out: out, Now: time.Now,
	}
	if change != nil {
		change(guard)
	}
	lines := make(chan string)
	go func() {
		for _, text := range texts {
			lines <- text
		}
		time.Sleep(wait)
		close(lines)
	}()
	guard.Run(context.Background(), lines)

	return out.String(), target
}

func TestLiveBlocksOnce(t *testing.T) {
	out, target := play(t, nil, 0, line("203.0.113.5", "/trap"), line("203.0.113.5", "/trap"), line("203.0.113.6", "/"))
	if len(target.calls) != 1 || target.calls[0] != "block 203.0.113.5" || !strings.Contains(out, "BLOCKED  203.0.113.5") {
		t.Errorf("%v\n%s", target.calls, out)
	}
}

func TestPracticeBlocksNobody(t *testing.T) {
	out, target := play(t, func(guard *Guard) { guard.Live = false }, 0, line("203.0.113.5", "/trap"))
	if len(target.calls) != 0 || !strings.Contains(out, "PRACTICE 203.0.113.5  would be blocked") {
		t.Errorf("%v\n%s", target.calls, out)
	}
}

func TestProxyAddressIsNeverBlockedAndIsExplained(t *testing.T) {
	texts := make([]string, 150)
	for at := range texts {
		texts[at] = line("172.20.0.1", "/trap")
	}
	out, target := play(t, nil, 0, texts...)
	if len(target.calls) != 0 || strings.Count(out, "WARNING") != 1 || !strings.Contains(out, "172.20.0.1") {
		t.Errorf("%v\n%s", target.calls, out)
	}
}

func TestJudge(t *testing.T) {
	for answer, blocks := range map[fixed]int{"attack": 1, "normal": 0, "unsure": 0, "": 0} {
		out, target := play(t, func(guard *Guard) { guard.Judge = answer }, 300*time.Millisecond, line("203.0.113.5", "/.env"))
		if len(target.calls) != blocks {
			t.Errorf("%q: %v\n%s", answer, target.calls, out)
		}
	}
	// Without a signal from the rules the judge is not even asked.
	if out, _ := play(t, func(guard *Guard) { guard.Judge = fixed("attack") }, 100*time.Millisecond, line("203.0.113.5", "/")); out != "" {
		t.Errorf("got %s", out)
	}
	// The limit of the day.
	if out, target := play(t, func(guard *Guard) { guard.Judge, guard.PerDay = fixed("attack"), 0 }, 100*time.Millisecond, line("203.0.113.5", "/.env")); len(target.calls) != 0 {
		t.Errorf("got %s", out)
	}
}

func TestBlockIsTriedAgain(t *testing.T) {
	out, target := play(t, func(guard *Guard) { guard.List.Target.(*recorder).fail = 1 }, 0, line("203.0.113.5", "/trap"))
	if len(target.calls) != 1 {
		t.Errorf("%v\n%s", target.calls, out)
	}
}

func TestWebhook(t *testing.T) {
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { raw, _ := io.ReadAll(r.Body); got = string(raw) }))
	defer server.Close()
	play(t, func(guard *Guard) { guard.Webhook = server.URL }, 0, line("203.0.113.5", "/.git/<!channel>"), line("203.0.113.5", "/.env"))
	if !strings.Contains(got, "Blocked 203.0.113.5") || strings.Contains(got, "<!channel>") || strings.Contains(got, `\u003c!channel`) {
		t.Errorf("got %s", got)
	}
}

func TestFollow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.log")
	write := func(text string) {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		file.WriteString(text)
		file.Close()
	}
	write("old\n")
	ctx, cancel := context.WithCancel(context.Background())
	lines, ended := make(chan string, 10), make(chan error, 1)
	go func() { ended <- Follow(ctx, path, 5*time.Millisecond, lines) }()
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-lines:
			if got != want {
				t.Fatalf("want %q, got %q", want, got)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no %q", want)
		}
	}
	time.Sleep(50 * time.Millisecond)
	write("one\ntw")
	expect("one")
	time.Sleep(20 * time.Millisecond)
	write("o\n")
	expect("two")
	write(strings.Repeat("x", maxLine*3) + "\nafter\n")
	expect("after")
	os.Rename(path, path+".1")
	write("rotated\n")
	expect("rotated")
	os.Truncate(path, 0)
	time.Sleep(30 * time.Millisecond)
	write("e\n")
	expect("e")
	cancel()
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

func TestLinesDropsLongOnes(t *testing.T) {
	lines := make(chan string, 10)
	if err := Lines(context.Background(), strings.NewReader("a\n"+strings.Repeat("x", maxLine*2)+"\nb"), lines); err != nil {
		t.Fatal(err)
	}
	close(lines)
	var got []string
	for text := range lines {
		got = append(got, strings.TrimSpace(text))
	}
	if strings.Join(got, ",") != "a,b" {
		t.Errorf("got %v", got)
	}
}
