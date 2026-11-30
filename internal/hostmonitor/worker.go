package hostmonitor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/kenzietann/omamori/internal/aiwatch"
	"github.com/kenzietann/omamori/internal/nativereview"
	"github.com/kenzietann/omamori/internal/outbound"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/watchconfig"
)

const workerPoll = 15 * time.Second
const settingsPoll = time.Second
const modelTimeout = 3 * time.Minute

type worker struct {
	db       *store.DB
	id, path string
	load     func(string) (watchconfig.Settings, error)
	resolve  func(context.Context, string, watchconfig.Settings) (outbound.Provider, string, error)
	review   func(context.Context, outbound.Provider, string, []store.Event, int, int, map[string]int) (aiwatch.Result, error)
	deliver  func(context.Context, string, watchconfig.Settings, int, string) string
	now      func() time.Time
	last     watchconfig.Settings
}

func newWorker(db *store.DB, id, path string) *worker {
	return &worker{db: db, id: id, path: path, load: watchconfig.Load, resolve: watchconfig.Resolve, review: aiwatch.ReviewWindow, deliver: watchconfig.Deliver, now: time.Now}
}

// Start runs after the collector acquires its per-store lock. Closing the TUI
// does not stop either goroutine. Stop joins them before the database is closed.
func Start(parent context.Context, db *store.DB, id, path string) func() {
	ctx, cancel := context.WithCancel(parent)
	w := newWorker(db, id, path)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for db.RecoverAISpend(ctx, id) != nil {
			if !wait(ctx, workerPoll) {
				return
			}
		}
		for ctx.Err() == nil {
			if err := w.cycle(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, store.ErrNotFound) {
				// Storage errors must not stop deterministic collection. A stale
				// monitor heartbeat is visible even if SQLite cannot persist the failure.
				if st, e := db.AIState(ctx, id); e == nil {
					_ = w.health(ctx, st, "Storage error", "Could not persist or read the monitor checkpoint; retrying.")
				}
			}
			if !wait(ctx, workerPoll) {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		_ = db.RecoverNotices(ctx, id)
		for ctx.Err() == nil {
			w.notices(ctx)
			if !wait(ctx, 30*time.Second) {
				return
			}
		}
	}()
	return func() { cancel(); wg.Wait() }
}

func wait(ctx context.Context, delay time.Duration) bool {
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (w *worker) health(ctx context.Context, s store.AIState, state, detail string) error {
	now := w.now().UTC()
	if s.State == state && s.Detail == detail && now.Sub(s.Updated) < 30*time.Second {
		return nil
	}
	s.State, s.Detail, s.Updated = state, detail, now
	return w.db.SetAIState(ctx, w.id, s)
}

// Cancel a network call promptly on pause, credential removal or a changed
// destination. Resolve additionally checks the current settings at dispatch.
func (w *worker) requestContext(parent context.Context, expected watchconfig.Settings) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(parent, modelTimeout)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for wait(ctx, settingsPoll) {
			s, err := w.load(w.path)
			if err != nil || s != expected {
				cancel()
				return
			}
		}
	}()
	return ctx, func() { cancel(); <-done }
}

func (w *worker) cycle(ctx context.Context) error {
	err := w.next(ctx)
	if errors.Is(err, errWaitingBudget) || errors.Is(err, errConfigChanged) || errors.Is(err, errReviewDeferred) {
		return nil
	}
	return err
}
func (w *worker) next(ctx context.Context) error {
	st, err := w.db.AIState(ctx, w.id)
	if err != nil {
		return err
	}
	s, err := w.load(w.path)
	if err != nil {
		return w.health(ctx, st, "Needs setup", "AI monitor settings or credentials are unreadable. Check AI monitor settings.")
	}
	now := w.now().UTC()
	if s.Revision != st.PolicyRevision || (s != w.last && w.last.Provider != "") {
		st.Activity = nativereview.ActivitySketch{}
		st.PolicyRevision = s.Revision
		st.OverlapIDs = nil
		st.RetryAt = time.Time{}
		st.ConsecutiveFailures = 0
		st.Updated, st.State, st.Detail = now, "Configuring", "Applying updated watch settings."
		if err := w.db.SetAIState(ctx, w.id, st); err != nil {
			return err
		}
	}
	w.last = s
	if st.Provider != s.Provider || s.Model != "auto" && st.Model != s.Model {
		st.Model = s.Model
	}
	st.Provider = s.Provider
	// In addition to the grant timestamp, bind cloud sends to an ordinal
	// established by this worker. Even a clock correction cannot select
	// evidence from before the operator granted the current destination.
	if s.Enabled && s.Provider != "ollama" && st.Grant != s.RemoteConsent {
		if s.RemoteConsent == "" || s.RemoteSince.IsZero() {
			return w.health(ctx, st, "Needs setup", "Authorize this cloud provider in AI monitor settings.")
		}
		head, err := w.db.AIHead(ctx, w.id, st.Cursor)
		if err != nil {
			return err
		}
		st.Grant, st.OverlapIDs = s.RemoteConsent, nil
		st.Activity = nativereview.ActivitySketch{}
		if head > st.Cursor {
			return w.skip(ctx, st, head, "Waiting for new evidence", "Cloud review starts with the next ingested observation.")
		}
		if err := w.db.SetAIState(ctx, w.id, st); err != nil {
			return err
		}
	}
	if !s.Enabled {
		st.Activity = nativereview.ActivitySketch{}
		st.OverlapIDs = nil
		head, err := w.db.AIHead(ctx, w.id, st.Cursor)
		if err != nil {
			return err
		}
		if head > st.Cursor {
			return w.skip(ctx, st, head, "Paused", "New observations remain searchable while AI reviews are paused.")
		}
		return w.health(ctx, st, "Paused", "New observations remain searchable while AI reviews are paused.")
	}
	if now.Before(st.RetryAt) {
		return w.health(ctx, st, st.State, st.Detail)
	}
	workflow := s.WorkflowScope == watchconfig.NativeSensors || s.WorkflowScope == watchconfig.NativeInvestigations
	checkedWorkflow := false
	if workflow && st.LastReviewLane != "workflow" {
		handled, err := w.reviewWorkflow(ctx, &st, s)
		if handled || err != nil {
			return err
		}
		checkedWorkflow = true
	}
	count, err := w.db.AIQueueDepth(ctx, w.id, st.Cursor)
	if err != nil {
		return err
	}
	if count == 0 {
		head, err := w.db.AIHead(ctx, w.id, st.Cursor)
		if err != nil {
			return err
		}
		if head > st.Cursor {
			// Recheck the queue to distinguish retention from a concurrently
			// committed ingest between depth and watermark reads.
			remaining, err := w.db.AIQueueDepth(ctx, w.id, st.Cursor)
			if err != nil {
				return err
			}
			if remaining == 0 {
				return w.skip(ctx, st, head, "Monitoring", "Retention removed queued observations before model review.")
			}
			return nil
		}
		if workflow && !checkedWorkflow {
			handled, err := w.reviewWorkflow(ctx, &st, s)
			if handled || err != nil {
				return err
			}
		}
		state, detail := "Waiting for telemetry", "Watching for newly collected events. The model is checked on the first review."
		if !st.LastReview.IsZero() {
			state, detail = "Monitoring", "Watching for new events. The last model review completed."
		}
		return w.health(ctx, st, state, detail)
	}
	eligibleSince := s.RemoteSince
	if s.ResumeSince.After(eligibleSince) {
		eligibleSince = s.ResumeSince
	}
	win, err := w.db.AIWindow(ctx, w.id, st.Cursor, eligibleSince, len(st.OverlapIDs) > 0)
	if err != nil {
		return err
	}
	if win.End <= st.Cursor {
		return nil
	}
	win.Records = slices.DeleteFunc(win.Records, func(r store.AIRecord) bool { return r.Prior && !slices.Contains(st.OverlapIDs, r.Event.ID) })
	d := assessWindow(win, st.Activity, now)
	if !d.Review {
		if d.Next.Cursor != win.End {
			return w.skip(ctx, st, win.End, "Waiting for new evidence", "Observations outside the active grant or resume window stay local.")
		}
		previous := st.Cursor
		st.Cursor, st.Activity = win.End, d.Next
		st.LocalWindows++
		st.LocalRecords += int64(win.Population)
		st.Unreviewed += win.End - previous
		st.LastLocalCheck, st.Updated = now, now
		st.State, st.Detail = "Monitoring", fmt.Sprintf("%s. Grouped %d new records locally with zero model tokens.", d.Reason, win.Population)
		st, err = w.db.FinishAI(ctx, w.id, previous, st, nil)
		if err == nil && workflow && !checkedWorkflow {
			_, err = w.reviewWorkflow(ctx, &st, s)
		}
		return err
	}
	// Batch ordinary novelty over the call interval. Re-evaluate the queue on
	// the next poll so a new security signal can use an available slot early.
	if d.Coalesce && !st.LastAttempt.IsZero() && now.Before(st.LastAttempt.Add(time.Hour/time.Duration(s.MaxPerHour))) {
		if workflow && !checkedWorkflow {
			handled, err := w.reviewWorkflow(ctx, &st, s)
			if handled || err != nil {
				return err
			}
		}
		return w.health(ctx, st, "Grouping activity", "Gathering routine changes for the next review. Security signals are checked on each poll.")
	}
	pick := d.Pick
	result, model, err := w.dispatch(ctx, &st, s, &pick, "native")
	if errors.Is(err, aiwatch.ErrWindow) {
		return w.skip(ctx, st, win.End, "Limited coverage", "This window could not form a safe review packet. No model call was reserved.")
	}
	if err != nil {
		return err
	}
	st.LastLocalCheck = now
	st.Activity = d.AfterReview(pick, result)
	if d.Audit && st.Activity.LastAudit.Equal(now) {
		st.AuditReviews++
	} else {
		st.SignalReviews++
	}
	previous := st.Cursor
	st.Cursor, st.Updated = win.End, w.now().UTC()
	st.LastReview, st.RetryAt = st.Updated, time.Time{}
	st.Windowed += int64(pick.population)
	st.OverlapIDs = nil
	for _, e := range pick.events {
		if pick.fresh[e.ID] {
			st.OverlapIDs = append(st.OverlapIDs, e.ID)
		}
	}
	if len(st.OverlapIDs) > 4 {
		st.OverlapIDs = slices.Clone(st.OverlapIDs[len(st.OverlapIDs)-4:])
	}
	st.Windows++
	st.Reviewed += int64(len(pick.fresh))
	st.Unreviewed += win.End - previous - int64(len(pick.fresh))
	st.ConsecutiveFailures = 0
	st.State = "Monitoring"
	st.Detail = fmt.Sprintf("%s. %d new records reviewed, %d outside the sample, %d unsupported hypotheses suppressed.", d.Reason, len(pick.fresh), win.End-previous-int64(len(pick.fresh)), result.Suppressed)
	_, err = w.db.FinishAI(ctx, w.id, previous, st, checkedAlerts(result, pick, s.Provider, model))
	return err
}

func (w *worker) failed(ctx context.Context, st store.AIState, state, detail string, attempted bool) error {
	st.ConsecutiveFailures++
	if attempted {
		st.Failed++
	}
	d := 15 * time.Second * time.Duration(1<<min(st.ConsecutiveFailures-1, 4))
	st.RetryAt = w.now().UTC().Add(d)
	st.State, st.Detail, st.Updated = state, detail, w.now().UTC()
	return w.db.SetAIState(ctx, w.id, st)
}
func (w *worker) skip(ctx context.Context, st store.AIState, head int64, state, detail string) error {
	prev := st.Cursor
	st.OverlapIDs = nil
	st.Cursor = head
	st.Unreviewed += head - prev
	st.State, st.Detail, st.Updated = state, detail, w.now().UTC()
	_, err := w.db.FinishAI(ctx, w.id, prev, st, nil)
	return err
}

func (w *worker) notices(ctx context.Context) {
	s, err := w.load(w.path)
	if err != nil || !s.Desktop && s.WebhookHost == "" {
		return
	}
	ids, level, err := w.db.ClaimNotices(ctx, w.id, s.MinLevel, w.now())
	if err != nil || len(ids) == 0 {
		return
	}
	nctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	status := w.deliver(nctx, w.path, s, len(ids), level)
	cancel()
	save, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer stop()
	_ = w.db.FinishNotices(save, w.id, ids, status)
}
