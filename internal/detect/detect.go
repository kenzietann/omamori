// Package detect scores what each client does. Every signal is worth points, points count for a few hours, and
// a client that reaches BlockAt is an attacker. Which signals made the score is always kept, so that a person can
// see why.
//
// Autonomous attack tools change their name and slow down when asked to, so nothing here depends on the name of
// a tool or on speed alone.
package detect

import (
	"cmp"
	"container/list"
	"fmt"
	"hash/maphash"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/accesslog"
)

const (
	BlockAt  = 100 // an attacker
	ReviewAt = 40  // unclear: worth a look by a person or the AI judge

	// window is long because a quiet agent sends a request now and then, for hours.
	window = 6 * time.Hour
	// weakLimit is the most that weak signals give together. They alone never block anybody.
	weakLimit = 80

	recentRequests = 256 // per client, 24 bytes each
	samples        = 40  // requests kept as text, only for clients that have points
	maxClients     = 5000
)

// Signal is one reason.
type Signal struct {
	Name   string    `json:"name"`
	Detail string    `json:"detail"`
	Points int       `json:"points"`
	Time   time.Time `json:"time"`
	weak   bool
}

// Sample is one request as the judge and a person see it.
type Sample struct {
	Time   time.Time
	Method string
	Target string
	Status int
}

type request struct {
	time   int64 // seconds
	path   uint64
	size   int32
	failed bool
	broken bool // the app did not understand it, or fell over
	asset  bool
}

type client struct {
	key     netip.Prefix
	recent  []request // a ring once it is full
	next    int
	signals map[string]Signal
	samples []Sample
	logins  []time.Time
	scored  int // how many requests were seen since the last look at the whole ring
}

// Finding is the state of a client after a request that added a signal.
type Finding struct {
	Client  netip.Prefix
	Score   int
	Signals []Signal
	Samples []Sample
	Time    time.Time
}

// Detector keeps its clients in memory only. It is for one goroutine.
type Detector struct {
	traps   map[string]bool
	clients map[netip.Prefix]*list.Element
	order   *list.List // the client seen last is in front
	seed    maphash.Seed
}

// New takes the trap paths of the site: addresses that no visitor is ever led to.
func New(traps []string) *Detector {
	detector := &Detector{traps: map[string]bool{}, clients: map[netip.Prefix]*list.Element{}, order: list.New(), seed: maphash.MakeSeed()}
	for _, trap := range traps {
		detector.traps[normal(strings.ToLower(trap))] = true
	}

	return detector
}

// Key is who counts as one client: an IPv4 address, or the /64 network that one IPv6 line usually has.
func Key(address netip.Addr) netip.Prefix {
	bits := 32
	if address.Is6() {
		bits = 64
	}
	prefix, _ := address.Prefix(bits)

	return prefix
}

// Clients is how many clients are in memory.
func (detector *Detector) Clients() int { return len(detector.clients) }

// Forget drops a client, so that one whose block has ended starts again at zero.
func (detector *Detector) Forget(key netip.Prefix) {
	if element, ok := detector.clients[key]; ok {
		detector.order.Remove(element)
		delete(detector.clients, key)
	}
}

// Add looks at one request. The finding is nil when the request added nothing.
func (detector *Detector) Add(req accesslog.Request) *Finding {
	current := detector.client(Key(req.Address))
	path, whole := decode(req.Target)
	path = normal(path)
	failed := req.Status >= 400 && req.Status < 500

	entry := request{time: req.Time.Unix(), path: maphash.String(detector.seed, path), size: int32(min(req.Bytes, 1<<30)), failed: failed, broken: req.Status == 400 || req.Status == 422 || req.Status == 500, asset: assets.MatchString(path)}
	if len(current.recent) < recentRequests {
		current.recent = append(current.recent, entry)
	} else {
		current.recent[current.next] = entry
		current.next = (current.next + 1) % recentRequests
	}

	before := current.score(req.Time)
	added := false
	add := func(id string, signal Signal) {
		signal.Time = req.Time
		old, had := current.signals[id]
		if current.signals == nil {
			current.signals = map[string]Signal{}
		}
		if had && old.Points >= signal.Points && req.Time.Sub(old.Time) < window {
			signal.Points = old.Points // it goes on: only the time is new
			signal.Detail = old.Detail
		} else {
			added = true
		}
		current.signals[id] = signal
	}

	if detector.traps[path] {
		add("trap", Signal{Name: "trap", Points: 100, Detail: "opened the trap page " + show(path)})
	}
	if probePaths.MatchString(path) && len(current.signals) < 64 {
		add("probe "+path, Signal{Name: "probe", Points: 50, Detail: "asked for " + show(path)})
	}
	if len(current.signals) < 64 {
		for _, attack := range attacks {
			if attack.pattern.MatchString(whole) {
				add("attack "+attack.name+" "+path, Signal{Name: attack.name, Points: 50, Detail: attack.name + " in " + show(whole)})
			}
		}
	}
	if toolAgents.MatchString(req.UserAgent) {
		add("tool", Signal{Name: "tool", Points: 40, weak: true, Detail: "calls itself " + show(req.UserAgent)})
	}
	if failed && req.Method == "POST" && loginPaths.MatchString(path) {
		current.logins = append(current.logins, req.Time)
		if len(current.logins) > 30 {
			current.logins = current.logins[1:]
		}
		count := 0
		for _, at := range current.logins {
			if req.Time.Sub(at) < time.Hour {
				count++
			}
		}
		switch {
		case count >= 30:
			add("logins", Signal{Name: "logins", Points: 100, Detail: "30 or more refused sign-ins in an hour"})
		case count >= 10:
			add("logins", Signal{Name: "logins", Points: 50, Detail: "10 or more refused sign-ins in an hour"})
		}
	}
	// Going through the ring costs more, so it is done for every eighth request.
	if current.scored++; current.scored%8 == 0 {
		detector.breadth(current, req.Time, add)
	}

	if len(current.signals) > 0 {
		if len(current.samples) == samples {
			current.samples = append(current.samples[:0], current.samples[1:]...)
		}
		current.samples = append(current.samples, Sample{Time: req.Time, Method: req.Method, Target: req.Target, Status: req.Status})
	}

	score := current.score(req.Time)
	if !added || score <= before {
		return nil
	}

	return &Finding{Client: current.key, Score: score, Signals: current.reasons(), Samples: append([]Sample(nil), current.samples...), Time: req.Time}
}

// breadth finds clients that try one address after another.
func (detector *Detector) breadth(current *client, now time.Time, add func(string, Signal)) {
	paths, failures := map[uint64]bool{}, map[uint64]bool{}
	sizes := map[int32]map[uint64]bool{}
	broken := 0
	for _, entry := range current.recent {
		if entry.asset || now.Unix()-entry.time > int64(window/time.Second) {
			continue
		}
		paths[entry.path] = true
		if entry.broken && now.Unix()-entry.time < 3600 {
			broken++
		}
		if entry.failed {
			failures[entry.path] = true
		} else if entry.size > 0 {
			step := entry.size / 64
			if sizes[step] == nil {
				sizes[step] = map[uint64]bool{}
			}
			sizes[step][entry.path] = true
		}
	}

	if len(failures)*2 >= len(paths) {
		switch {
		case len(failures) >= 50:
			add("guessing", Signal{Name: "guessing", Points: 100, Detail: "50 or more different addresses that do not exist or are refused"})
		case len(failures) >= 20:
			add("guessing", Signal{Name: "guessing", Points: 60, Detail: "20 or more different addresses that do not exist or are refused"})
		}
	}
	// A single-page app answers every address with the same page and status 200, so guessing shows only in this.
	for step, same := range sizes {
		if len(same)+len(sizes[step+1]) >= 40 {
			add("same", Signal{Name: "same answer", Points: 40, weak: true, Detail: "40 or more different addresses with an answer of the same size"})
			break
		}
	}
	// What a tool does to one address shows only in this when the log leaves out the query. A page with a mistake in
	// it can do the same, so it is a weak signal.
	if broken >= 30 {
		add("broken", Signal{Name: "broken requests", Points: 40, weak: true, Detail: "30 or more requests in an hour that the app could not use"})
	}
	if len(paths) >= 150 {
		add("wide", Signal{Name: "wide", Points: 40, weak: true, Detail: "150 or more different addresses"})
	}
}

func (detector *Detector) client(key netip.Prefix) *client {
	if element, ok := detector.clients[key]; ok {
		detector.order.MoveToFront(element)
		return element.Value.(*client)
	}
	if len(detector.clients) >= maxClients {
		oldest := detector.order.Back()
		delete(detector.clients, oldest.Value.(*client).key)
		detector.order.Remove(oldest)
	}
	created := &client{key: key}
	detector.clients[key] = detector.order.PushFront(created)

	return created
}

func (current *client) score(now time.Time) int {
	strong, weak := 0, 0
	for id, signal := range current.signals {
		if now.Sub(signal.Time) > window {
			delete(current.signals, id)
			continue
		}
		if signal.weak {
			weak += signal.Points
		} else {
			strong += signal.Points
		}
	}

	return strong + min(weak, weakLimit)
}

func (current *client) reasons() []Signal {
	out := make([]Signal, 0, len(current.signals))
	for _, signal := range current.signals {
		out = append(out, signal)
	}
	slices.SortFunc(out, func(a, b Signal) int {
		return cmp.Or(cmp.Compare(b.Points, a.Points), a.Time.Compare(b.Time), cmp.Compare(a.Detail, b.Detail))
	})

	return out
}

func normal(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if trimmed := strings.TrimRight(path, "/"); trimmed != "" {
		return trimmed
	}

	return "/"
}

// show makes text from an attacker safe for a terminal and a chat message, and short.
func show(text string) string {
	quoted := fmt.Sprintf("%+q", text)
	quoted = quoted[1 : len(quoted)-1]
	if len(quoted) > 120 {
		quoted = quoted[:120] + "..."
	}

	return quoted
}
