// Package guard puts the parts together: it reads requests, scores the clients, asks the AI judge about the unclear
// ones and blocks the attackers.
package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/kenzietann/omamori/internal/accesslog"
	"github.com/kenzietann/omamori/internal/block"
	"github.com/kenzietann/omamori/internal/detect"
	"github.com/kenzietann/omamori/internal/judge"
)

// judgePoints is what the verdict "attack" adds. With detect.ReviewAt it is just enough for a block, so the AI can
// only tip a case that the rules had found already.
const judgePoints = detect.BlockAt - detect.ReviewAt

// also stands between two reasons on the screen.
const also = "\n                  also: "

// Asker is the AI judge.
type Asker interface {
	Ask(ctx context.Context, finding detect.Finding) (judge.Verdict, error)
}

// Guard is one running guard.
type Guard struct {
	Detector *detect.Detector
	Rail     block.Guardrail
	List     *block.List
	Live     bool // false: say what would be blocked, and block nobody
	Duration time.Duration
	Judge    Asker // nil: no AI
	PerDay   int
	Webhook  string
	Out      io.Writer
	Now      func() time.Time

	requests, private int
	warned            bool
	quiet             map[netip.Prefix]time.Time // clients that are blocked, or would be, until then
	asked             map[netip.Prefix]time.Time
	tasks             chan func()
	failed            chan netip.Prefix // blocks that did not work: the client is looked at again
	printing          sync.Mutex
}

type verdict struct {
	finding detect.Finding
	verdict judge.Verdict
}

// Run works until the lines end or the context does.
func (guard *Guard) Run(ctx context.Context, lines <-chan string) {
	guard.quiet, guard.asked = map[netip.Prefix]time.Time{}, map[netip.Prefix]time.Time{}
	// Calls to Cloudflare and to chats are slow. They run one after another beside the reading of the log.
	guard.tasks = make(chan func(), 1024)
	guard.failed = make(chan netip.Prefix, 1024)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for task := range guard.tasks {
			task()
		}
	}()
	questions, verdicts := make(chan detect.Finding, 16), make(chan verdict, 16)
	ctx, cancel := context.WithCancel(ctx)
	var judging sync.WaitGroup
	if guard.Judge != nil {
		judging.Go(func() { guard.judge(ctx, questions, verdicts) })
	}
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	guard.expire()

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case line, open := <-lines:
			if !open {
				break loop
			}
			guard.line(line, questions)
		case answer := <-verdicts:
			guard.answer(answer)
		case client := <-guard.failed:
			delete(guard.quiet, client)
		case <-ticker.C:
			guard.expire()
		}
	}
	cancel()
	judging.Wait()
	close(guard.tasks)
	<-done
}

func (guard *Guard) say(format string, values ...any) {
	guard.printing.Lock()
	defer guard.printing.Unlock()
	fmt.Fprintf(guard.Out, "%s "+format+"\n", append([]any{guard.Now().Format("15:04:05")}, values...)...)
}

func (guard *Guard) task(run func()) {
	select {
	case guard.tasks <- run:
	default:
		guard.say("WARNING  too much is waiting, one action was dropped")
	}
}

func (guard *Guard) line(line string, questions chan<- detect.Finding) {
	request, ok := accesslog.Parse(line)
	if !ok {
		return
	}
	if request.Time.IsZero() {
		request.Time = guard.Now()
	}
	guard.requests++
	client := detect.Key(request.Address)
	if why := guard.Rail.Protects(client); why != "" {
		guard.private++
		if !guard.warned && guard.private >= 100 && guard.private*10 >= guard.requests*9 {
			guard.warned = true
			guard.say("WARNING  almost every request comes from %s: %s. Nobody can be blocked until the log has the address of the visitor.", block.Name(client), why)
		}
		return
	}
	if guard.Now().Before(guard.quiet[client]) {
		return // the last lines of a client that is blocked already
	}

	finding := guard.Detector.Add(request)
	switch {
	case finding == nil:
	case finding.Score >= detect.BlockAt:
		guard.act(*finding)
	case finding.Score >= detect.ReviewAt:
		guard.say("WATCHING %s  %d points: %s", block.Name(client), finding.Score, finding.Signals[0].Detail)
		if guard.Judge != nil && guard.Now().Sub(guard.asked[client]) > 10*time.Minute && len(finding.Samples) >= 1 {
			select {
			case questions <- *finding:
				guard.asked[client] = guard.Now()
			default: // the judge is busy; the next signal asks again
			}
		}
	}
}

func (guard *Guard) judge(ctx context.Context, questions <-chan detect.Finding, verdicts chan<- verdict) {
	for {
		select {
		case <-ctx.Done():
			return
		case finding := <-questions:
			allowed, err := guard.List.TakeJudgement(guard.Now(), guard.PerDay)
			if err != nil {
				guard.say("WARNING  the AI judge cannot count its calls: %v", err)
				continue
			}
			if !allowed {
				continue
			}
			answer, err := guard.Judge.Ask(ctx, finding)
			if err != nil {
				if ctx.Err() == nil {
					guard.say("WARNING  the AI judge gave no answer: %v. The rules go on without it.", err)
				}
				continue
			}
			select {
			case verdicts <- verdict{finding, answer}:
			case <-ctx.Done():
			}
		}
	}
}

func (guard *Guard) answer(answer verdict) {
	client := answer.finding.Client
	guard.say("AI JUDGE %s  %s: %s", block.Name(client), answer.verdict.Verdict, answer.verdict.Reason)
	if answer.verdict.Verdict != "attack" || guard.Now().Before(guard.quiet[client]) {
		return
	}
	finding := answer.finding
	finding.Score += judgePoints
	finding.Signals = append(finding.Signals, detect.Signal{Name: "AI judge", Points: judgePoints, Detail: "AI judge: " + answer.verdict.Reason, Time: guard.Now()})
	if finding.Score >= detect.BlockAt {
		guard.act(finding)
	}
}

func (guard *Guard) act(finding detect.Finding) {
	client, now := finding.Client, guard.Now()
	reasons := Reasons(finding)
	guard.Detector.Forget(client)
	guard.quiet[client] = now.Add(guard.Duration)
	if !guard.Live {
		guard.say("PRACTICE %s  would be blocked for %s: %s", block.Name(client), guard.Duration, strings.Join(reasons, also))
		guard.notify("Practice: " + block.Name(client) + " would be blocked. " + reasons[0])
		return
	}

	guard.task(func() {
		var entry block.Entry
		var err error
		for try := range 3 {
			if entry, err = guard.List.Block(context.Background(), client, reasons, now, guard.Duration); err == nil || errors.Is(err, block.ErrFull) {
				break
			}
			if try < 2 {
				time.Sleep(time.Duration(try+1) * time.Second)
			}
		}
		if err != nil {
			guard.say("FAILED   %s  could not be blocked: %v", block.Name(client), err)
			guard.send("FAILED: " + block.Name(client) + " is attacking and could not be blocked. " + reasons[0])
			select {
			case guard.failed <- client:
			default:
			}
			return
		}
		guard.say("BLOCKED  %s  until %s: %s", block.Name(client), entry.Until.Format("Jan 2 15:04"), strings.Join(reasons, also))
		guard.send("Blocked " + block.Name(client) + " until " + entry.Until.Format("Jan 2 15:04 MST") + ". " + reasons[0])
	})
}

// Reasons are the signals of a finding as sentences, the strongest first, at most five.
func Reasons(finding detect.Finding) []string {
	var reasons []string
	for _, signal := range finding.Signals {
		if len(reasons) == 5 {
			break
		}
		reasons = append(reasons, signal.Detail)
	}

	return reasons
}

func (guard *Guard) expire() {
	now := guard.Now()
	for client, until := range guard.quiet {
		if now.After(until) {
			delete(guard.quiet, client)
		}
	}
	for client, at := range guard.asked {
		if now.Sub(at) > time.Hour {
			delete(guard.asked, client)
		}
	}
	if !guard.Live {
		return
	}
	guard.task(func() {
		lifted, err := guard.List.Expire(context.Background(), now)
		for _, entry := range lifted {
			guard.say("RELEASED %s  the time is over", block.Name(entry.Client))
		}
		if err != nil {
			guard.say("WARNING  a block could not be lifted, it is tried again: %v", err)
		}
	})
}

func (guard *Guard) notify(text string) { guard.task(func() { guard.send(text) }) }

// send writes to a webhook. Slack reads "text" and Discord reads "content".
func (guard *Guard) send(text string) {
	if guard.Webhook == "" {
		return
	}
	// Neither chat may turn text from an attacker into a call to everybody. Slack writes one as <!channel>.
	text = strings.NewReplacer("<", "‹", ">", "›").Replace(text)
	body, _ := json.Marshal(map[string]any{"text": "Omamori: " + text, "content": "Omamori: " + text, "allowed_mentions": map[string]any{"parse": []string{}}})
	client := http.Client{Timeout: 10 * time.Second}
	response, err := client.Post(guard.Webhook, "application/json", bytes.NewReader(body))
	if err != nil {
		guard.say("WARNING  the webhook could not be reached") // the error would show its address, which is a secret
		return
	}
	response.Body.Close()
	if response.StatusCode >= 300 {
		guard.say("WARNING  the webhook answered %d", response.StatusCode)
	}
}
