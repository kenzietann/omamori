package hostmonitor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/kenzietann/omamori/internal/aiwatch"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/watchconfig"
)

func (w *worker) reviewWorkflow(ctx context.Context, st *store.AIState, s watchconfig.Settings) (bool, error) {
	if !s.Enabled || s.WorkflowScope == watchconfig.NativeOnly {
		return false, nil
	}
	since := s.WorkflowSince
	if s.ResumeSince.After(since) {
		since = s.ResumeSince
	}
	if s.RemoteSince.After(since) {
		since = s.RemoteSince
	}
	fence := int64(0)
	var storedSince time.Time
	if s.Provider != "ollama" {
		storedSince = since
		if s.RemoteConsent == "" || s.RemoteSince.IsZero() {
			return false, errConfigChanged
		}
		if s.RemoteConsent != st.WorkflowGrant {
			bound, err := w.db.BindWorkflowGrant(ctx, w.id, *st, s.RemoteConsent)
			if err != nil {
				return false, err
			}
			*st = bound
		}
		fence = st.WorkflowFence
	}
	jobs, err := w.db.WorkflowBatch(ctx, s.WorkflowScope, since, storedSince, fence, st.WorkflowSourceFence, w.now(), 6)
	if err != nil || len(jobs) == 0 {
		return false, err
	}
	pick := sample{workflow: true, fresh: map[string]bool{}, similar: map[string]int{}}
	var skipped []store.WorkflowJob
	for _, j := range jobs {
		e := j.ReviewEvent()
		if !aiwatch.WorkflowReviewable(e, w.now()) {
			skipped = append(skipped, j)
			continue
		}
		pick.events = append(pick.events, e)
		pick.fresh[e.ID] = true
	}
	if len(skipped) > 0 {
		st.State, st.Detail, st.Updated = "Monitoring", "Filtered investigation items lacking current, checkable evidence locally.", w.now().UTC()
		if err := w.db.FinishWorkflow(ctx, w.id, *st, skipped, nil, "", "", "insufficient facts", st.Updated); err != nil {
			return true, err
		}
	}
	pick.population = len(pick.events)
	if pick.population == 0 {
		return true, nil
	}
	jobs = slices.DeleteFunc(jobs, func(j store.WorkflowJob) bool { return !pick.fresh[j.EventID] })
	result, model, err := w.dispatch(ctx, st, s, &pick, "workflow")
	if errors.Is(err, aiwatch.ErrWindow) {
		st.State, st.Detail, st.Updated = "Limited coverage", "Skipped investigation evidence that could not form a safe packet.", w.now().UTC()
		return true, w.db.FinishWorkflow(ctx, w.id, *st, jobs, nil, "", "", "unsafe packet", st.Updated)
	}
	if err != nil {
		return true, err
	}
	// Budget fitting can select fewer items. Leave the rest queued for a future call.
	jobs = slices.DeleteFunc(jobs, func(j store.WorkflowJob) bool { return !pick.fresh[j.EventID] })
	st.Updated, st.State = w.now().UTC(), "Monitoring"
	st.WorkflowReviews++
	st.WorkflowReviewed += int64(len(jobs))
	st.Detail = fmt.Sprintf("Reviewed %d selected %s observations. %d checked triage findings.", len(jobs), jobs[0].Kind, len(result.Findings))
	findings := checkedAlerts(result, pick, s.Provider, model)
	return true, w.db.FinishWorkflow(ctx, w.id, *st, jobs, findings, s.Provider, model, "reviewed", st.Updated)
}
