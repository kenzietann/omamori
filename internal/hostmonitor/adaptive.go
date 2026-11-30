package hostmonitor

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/aiwatch"
	"github.com/kenzietann/omamori/internal/nativereview"
	"github.com/kenzietann/omamori/internal/store"
)

type adaptiveDecision struct {
	Pick             sample
	Next             nativereview.ActivitySketch
	Review, Audit    bool
	Coalesce         bool
	Reason           string
	Novel, Compacted int
	now              time.Time
	patterns         map[string]nativereview.ActivityPattern
	pairs            []activityPair
	byID             map[string]string
	auditID          string
}
type activityPair struct {
	key string
	ids []string
}

// A recurring rule or checked sequence is still recorded by deterministic
// detection on every occurrence. Bound how soon it can cause another model call.
const signalReviewInterval = 10 * time.Minute

type activityGroup struct {
	key                                               string
	first, last                                       int
	frequency                                         int
	rule, security, novel, recurring, surge, behavior bool
}

func meaningful(v string) bool {
	return v != "" && v != "-" && v != "unknown" && !strings.HasPrefix(v, "[")
}
func strongActivity(f map[string]string) bool {
	return meaningful(f["command"]) || meaningful(f["file"]) || meaningful(f["program"]) || meaningful(f["src_ip"]) || meaningful(f["dst_ip"]) || meaningful(f["target_user"])
}
func securityAction(f map[string]string) bool {
	switch f["action"] {
	case "user_created", "group_add", "cron_replace", "kernel_panic", "ssh_penalty", "max_auth_attempts":
		return true
	case "sudo", "su":
		return f["outcome"] == "failure"
	}
	return false
}

// assessWindow is side-effect free. A failed call or a cancelled dispatch
// leaves the durable sketch untouched. Next contains observations only;
// AfterReview adds review credit for exactly the post-preflight, submitted IDs.
func assessWindow(win store.AIWindow, previous nativereview.ActivitySketch, now time.Time) adaptiveDecision {
	d := adaptiveDecision{now: now.UTC(), Next: previous, Pick: sample{population: win.Population, fresh: map[string]bool{}, similar: map[string]int{}}}
	if win.End <= win.Start || len(win.Records) == 0 {
		d.Reason = "No new eligible observations"
		return d
	}
	cold := !previous.ValidFor(win.Start, now)
	if cold {
		d.Next = nativereview.ActivitySketch{Version: nativereview.ActivityVersion, Patterns: map[string]nativereview.ActivityPattern{}}
	} else {
		d.Next = previous.Clone()
	}
	d.Next.Cursor = win.End
	d.Next.Trim(now)
	d.Audit = cold || d.Next.LastAudit.IsZero() || now.Sub(d.Next.LastAudit) >= nativereview.AuditPeriod
	// Keep the bounded persisted predecessor intact for all novelty tests.
	prior := d.Next.Patterns
	d.patterns = make(map[string]nativereview.ActivityPattern, len(prior)+len(win.Records))
	for k, p := range prior {
		d.patterns[k] = p
	}
	d.byID = make(map[string]string, len(win.Records))
	keys := make([]string, len(win.Records))
	freq := make([]int, len(win.Records))
	groups := map[string]*activityGroup{}
	var fresh []int
	coarse := map[nativereview.Signature]int{}
	for i, r := range win.Records {
		keys[i] = nativereview.ActivityKey(r.Event.RunID, r.Event.Source, r.Event.Fields)
		if r.RuleMatch {
			keys[i] = transitionKey("rule-match", keys[i])
		}
		d.byID[r.Event.ID] = keys[i]
		if !r.Prior {
			fresh = append(fresh, i)
			if win.Population == 0 {
				coarse[nativereview.EventSignature(r.Event.Source, r.Event.Fields)]++
			}
		}
	}
	if len(fresh) == 0 {
		d.Next = previous
		d.Audit = false
		d.Reason = "No new eligible observations"
		return d
	}
	if d.Pick.population == 0 {
		d.Pick.population = len(fresh)
	}
	for i, r := range win.Records {
		freq[i] = r.Similar
		if win.Population == 0 {
			freq[i] = coarse[nativereview.EventSignature(r.Event.Source, r.Event.Fields)]
		}
		if r.Prior {
			continue
		}
		key := keys[i]
		p := prior[key]
		g := groups[key]
		if g == nil {
			share := min(10000, freq[i]*10000/d.Pick.population)
			g = &activityGroup{key: key, first: i, frequency: freq[i], novel: p.ReviewedAt == 0, recurring: p.FlaggedAt > now.Add(-24*time.Hour).Unix() && p.ReviewedAt <= now.Add(-signalReviewInterval).Unix(), surge: p.ReviewedAt != 0 && freq[i] >= 8 && share-p.Share >= 2000 && share >= 4*max(1, p.Share)}
			groups[key] = g
			p.Share = share
			d.patterns[key] = p
			if g.novel {
				d.Novel++
			}
		}
		g.last = i
		due := p.ReviewedAt == 0 || p.ReviewedAt <= now.Add(-signalReviewInterval).Unix()
		g.rule = g.rule || (r.RuleMatch && due)
		g.security = g.security || (securityAction(r.Event.Fields) && due)
		g.behavior = g.behavior || r.NativeCandidate || strongActivity(r.Event.Fields)
		p = d.patterns[key]
		p.Ordinal = max(p.Ordinal, r.Ordinal)
		p.SeenAt = now.Unix()
		d.patterns[key] = p
	}
	patterns := make([]*activityGroup, 0, len(groups))
	for _, g := range groups {
		patterns = append(patterns, g)
	}
	score := func(g *activityGroup) int {
		switch {
		case g.rule:
			return 7
		case g.security:
			return 6
		case g.recurring:
			return 5
		case g.novel && g.behavior:
			return 4
		case g.novel:
			return 3
		case g.surge:
			return 2
		default:
			return 1
		}
	}
	slices.SortFunc(patterns, func(a, b *activityGroup) int {
		if n := cmp.Compare(score(b), score(a)); n != 0 {
			return n
		}
		if d.Audit {
			if n := cmp.Compare(prior[a.key].ReviewedAt, prior[b.key].ReviewedAt); n != 0 {
				return n
			}
		}
		if n := cmp.Compare(a.frequency, b.frequency); n != 0 {
			return n
		}
		return cmp.Compare(a.first, b.first)
	})
	sequence, sequenceReason := d.sequences(win.Records, keys, prior)
	d.Next.Patterns = d.patterns
	// Trim a copy: an item dropped by the bounded sketch may be the one that
	// survives packet fitting. Preserve transient metadata until AfterReview.
	d.Next = d.Next.Clone()
	d.Next.Trim(now)
	first := patterns[0]
	budget := 8
	switch {
	case len(sequence) > 0:
		d.Reason = sequenceReason
		budget = 12
	case first.rule:
		d.Reason = "Native rule evidence"
		budget = 12
	case first.security:
		d.Reason = "Security-relevant host change"
		budget = 10
	case first.recurring:
		d.Reason = "Previously flagged behavior recurred"
	case cold || d.Next.LastAudit.IsZero():
		d.Reason = "Initial host baseline audit"
		budget = 6
	case d.Novel > 0:
		d.Reason = "New or previously unsampled host behavior"
		d.Coalesce = !slices.ContainsFunc(patterns, func(g *activityGroup) bool {
			return g.novel && g.behavior || g.surge
		})
	case first.surge:
		d.Reason = "Changed activity mix"
	case win.OmittedBehaviors > 0:
		d.Reason = "High-diversity window with unrepresented behaviors"
		d.Coalesce = true
	case d.Audit:
		d.Reason = "Periodic host baseline audit"
		d.Coalesce = true
		budget = 4
	default:
		d.Reason = "Previously assessed routine behavior"
		d.Compacted = d.Pick.population
		return d
	}
	d.Review = true
	chosen := make(map[int]bool, budget)
	add := func(i int) {
		if i >= 0 && len(chosen) < budget {
			chosen[i] = true
		}
	}
	// Prefer the latest event of a selected sequence, usually its outcome.
	// Preserve its preceding observations ahead of incidental context when
	// a packet or a nearly exhausted daily allowance requires thinning.
	prioritize := func(i int) {
		add(i)
		id := win.Records[i].Event.ID
		if chosen[i] && !slices.Contains(d.Pick.priority, id) {
			d.Pick.priority = append(d.Pick.priority, id)
		}
	}
	for i := len(sequence) - 1; i >= 0; i-- {
		prioritize(sequence[i])
	}
	if len(sequence) == 0 && (!d.Audit || first.rule || first.security || first.recurring || first.surge || first.novel && first.behavior) {
		prioritize(first.first)
	}
	// Rotate the audit among the oldest assessed behaviors. A busy signal
	// window can still inspect a routine representative when an audit is due.
	if d.Audit && !cold {
		oldest := patterns[0]
		for _, g := range patterns[1:] {
			if prior[g.key].ReviewedAt < prior[oldest.key].ReviewedAt {
				oldest = g
			}
		}
		prioritize(oldest.first)
		d.auditID = win.Records[oldest.first].Event.ID
	}
	// Keep at least one unmatched, newly seen behavior when a busy rule is
	// also generating candidates. The model still decides its significance.
	for _, g := range patterns {
		if g.novel && !g.rule {
			prioritize(g.first)
			break
		}
	}
	for _, g := range patterns {
		add(g.first)
	}
	// Include contrasting first/last occurrences and true prior context only
	// when they add evidence for a selected behavior or combined sequence.
	for _, g := range patterns {
		if chosen[g.first] {
			add(g.last)
		}
	}
	for i, r := range win.Records {
		if r.Prior && groups[keys[i]] != nil && chosen[groups[keys[i]].first] {
			add(i)
		}
	}
	// A baseline/generic sample also inspects the middle of a heavy class.
	// Avoid padding a routine audit with 32 interchangeable rows.
	if len(fresh) > 2 {
		add(fresh[len(fresh)/2])
	}
	for i, r := range win.Records {
		if !chosen[i] {
			continue
		}
		d.Pick.events = append(d.Pick.events, r.Event)
		d.Pick.similar[r.Event.ID] = freq[i]
		if !r.Prior {
			d.Pick.fresh[r.Event.ID] = true
		}
	}
	return d
}

func transitionKey(a, b string) string {
	key := sha256.Sum256([]byte("native-transition-v1\x00" + a + "\x00" + b))
	return hex.EncodeToString(key[:])
}

// Check a short authentication sequence and new ordered behaviors of the same
// account. Prior context must already be grant-eligible. Source event times
// govern order; replayed IDs and equal timestamps cannot create an ordered pair.
func (d *adaptiveDecision) sequences(rows []store.AIRecord, keys []string, prior map[string]nativereview.ActivityPattern) ([]int, string) {
	order := make([]int, len(rows))
	for i := range rows {
		order[i] = i
	}
	slices.SortStableFunc(order, func(x, y int) int { return rows[x].Event.Time.Compare(rows[y].Event.Time) })
	failed := map[[3]string][]int{}
	lastCommand := map[[3]string]int{}
	var best []int
	reason := ""
	rankBest := 0
	offer := func(indices []int, rank int, text, key string) {
		p := prior[key]
		if p.ReviewedAt != 0 && (rank == 1 || p.ReviewedAt > d.now.Add(-signalReviewInterval).Unix()) {
			return
		}
		if rank <= rankBest || !slices.ContainsFunc(indices, func(i int) bool { return !rows[i].Prior }) {
			return
		}
		best = slices.Clone(indices)
		rankBest = rank
		reason = text
		ids := make([]string, 0, len(indices))
		for _, i := range indices {
			ids = append(ids, rows[i].Event.ID)
			p.Ordinal = max(p.Ordinal, rows[i].Ordinal)
		}
		p.SeenAt = d.now.Unix()
		d.patterns[key] = p
		d.pairs = append(d.pairs, activityPair{key, ids})
	}
	for _, i := range order {
		r := rows[i]
		f := r.Event.Fields
		if f["action"] == "login" && meaningful(f["user"]) && meaningful(f["src_ip"]) {
			actor := [3]string{r.Event.RunID, f["user"], f["src_ip"]}
			list := failed[actor]
			for len(list) > 0 && r.Event.Time.Sub(rows[list[0]].Event.Time) > 10*time.Minute {
				list = list[1:]
			}
			switch f["outcome"] {
			case "failure":
				list = append(list, i)
				if len(list) > 5 {
					list = list[len(list)-5:]
				}
				failed[actor] = list
				if len(list) >= 3 {
					offer(list, 2, "Repeated authentication failures", transitionKey("auth-failures", keys[i]))
				}
			case "success":
				if len(list) >= 3 && r.Event.Time.After(rows[list[len(list)-1]].Event.Time) {
					offer(append(slices.Clone(list), i), 3, "Authentication failures followed by success", transitionKey("auth-recovery", transitionKey(keys[list[len(list)-1]], keys[i])))
				}
				delete(failed, actor)
			}
		}
		if !meaningful(f["command"]) || !meaningful(f["user"]) {
			continue
		}
		actor := [3]string{r.Event.RunID, f["user"], f["target_user"]}
		j, ok := lastCommand[actor]
		lastCommand[actor] = i
		if !ok || rows[j].Event.Fields["command"] == f["command"] || r.Prior || !r.Event.Time.After(rows[j].Event.Time) || r.Event.Time.Sub(rows[j].Event.Time) > 10*time.Minute {
			continue
		}
		key := transitionKey(keys[j], keys[i])
		offer([]int{j, i}, 1, "Unreviewed command sequence for one account", key)
	}
	return best, reason
}

func (d adaptiveDecision) AfterReview(actual sample, result aiwatch.Result) nativereview.ActivitySketch {
	next := d.Next.Clone()
	if !d.Review || len(actual.fresh) == 0 {
		return next
	}
	flagged := map[string]bool{}
	for _, f := range result.Findings {
		for _, id := range f.EventIDs {
			flagged[id] = true
		}
	}
	included := map[string]bool{}
	credit := func(key string, positive bool) {
		p, ok := d.patterns[key]
		if !ok {
			return
		}
		p.ReviewedAt = d.now.Unix()
		if positive {
			p.FlaggedAt = d.now.Unix()
		}
		next.Patterns[key] = p
	}
	for _, e := range actual.events {
		included[e.ID] = true
		if actual.fresh[e.ID] {
			credit(d.byID[e.ID], flagged[e.ID])
		}
	}
	for _, pair := range d.pairs {
		if !slices.ContainsFunc(pair.ids, func(id string) bool { return !included[id] }) {
			credit(pair.key, !slices.ContainsFunc(pair.ids, func(id string) bool { return !flagged[id] }))
		}
	}
	if d.Audit && (d.auditID == "" || included[d.auditID]) {
		next.LastAudit = d.now
	}
	next.Trim(d.now)
	return next
}
