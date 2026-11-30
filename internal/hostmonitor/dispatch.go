package hostmonitor

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/kenzietann/omamori/internal/aiwatch"
	"github.com/kenzietann/omamori/internal/outbound"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/watchconfig"
)

var (
	errWaitingBudget  = errors.New("waiting for background AI allowance")
	errReviewDeferred = errors.New("review deferred with status")
	errConfigChanged  = errors.New("watch configuration changed")
)

// Both automatic review paths must pass the same preflight, admission and
// accounting before a generation. No model request is needed to measure it.
func (w *worker) dispatch(ctx context.Context, st *store.AIState, s watchconfig.Settings, pick *sample, lane string) (aiwatch.Result, string, error) {
	var result aiwatch.Result
	dir := filepath.Dir(w.path)
	output := s.MaxTokens
	fitted, err := fitForDispatch(dir, *pick, output)
	if err != nil {
		return result, "", err
	}
	*pick = fitted
	now := w.now().UTC()
	stop := func(reason, detail string, retry time.Time) error {
		st.RetryAt = retry
		if err := w.health(ctx, *st, reason, detail); err != nil {
			return err
		}
		return errWaitingBudget
	}
	st.Attempts = slices.DeleteFunc(st.Attempts, func(n int64) bool { return !time.Unix(0, n).After(now.Add(-time.Hour)) })
	if len(st.Attempts) >= s.MaxPerHour {
		return result, "", stop("Rate limited", "Hourly model-call limit reached. Evidence collection continues.", time.Unix(0, st.Attempts[0]).UTC().Add(time.Hour))
	}
	usage, err := w.db.AIDailyUsage(ctx, now)
	if err != nil {
		return result, "", err
	}
	remaining := int64(s.MaxTokensPerDay) - usage.Charged()
	waitDay := func() error {
		return stop("Daily token limit", fmt.Sprintf("The next review needs more than the remaining %d tokens. Evidence stays queued.", max(0, remaining)), now.Truncate(24*time.Hour).Add(24*time.Hour))
	}
	if remaining <= 0 {
		return result, "", waitDay()
	}

	callCtx, cancel := w.requestContext(ctx, s)
	defer cancel()
	provider, model, err := w.resolve(callCtx, w.path, s)
	deferFailure := func(title, detail string, attempted bool) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := w.failed(ctx, *st, title, detail, attempted); err != nil {
			return err
		}
		return errReviewDeferred
	}
	if err != nil {
		title := "Needs setup"
		if s.Provider == "ollama" {
			title = "Waiting for local model"
		}
		return result, "", deferFailure(title, err.Error(), false)
	}
	measure, review := aiwatch.MeasureWindow, w.review
	if pick.workflow {
		measure, review = aiwatch.MeasureWorkflowWindow, aiwatch.ReviewWorkflowWindow
	}
	var cost outbound.RequestCost
	for {
		cost, err = measure(provider, dir, pick.events, output, pick.population, pick.similar)
		if err != nil {
			return result, "", deferFailure("Limited coverage", "Could not measure the guarded model request. Evidence stays queued.", false)
		}
		if int64(cost.InputReserve+cost.OutputReserve) <= remaining {
			break
		}
		if len(pick.events) > 1 {
			next := thinSample(*pick)
			if len(next.fresh) > 0 {
				if fitted, err := fitForDispatch(dir, next, output); err == nil {
					*pick = fitted
					continue
				}
			}
		}
		if output > 128 {
			output = 128
			continue
		}
		return result, "", waitDay()
	}
	newSettings, err := w.load(w.path)
	if err != nil || newSettings != s {
		return result, "", errConfigChanged
	}
	// Model resolution can straddle UTC midnight. Charge the dispatch day.
	now = w.now().UTC()
	request := *st
	request.Model, request.LastReviewLane, request.LastAttempt = model, lane, now
	request.Attempts = append(slices.Clone(st.Attempts), now.UnixNano())
	request.State, request.Updated = "Analyzing", now
	request.Detail = fmt.Sprintf("Reviewing %d selected observations. Reserved up to %d input and %d output tokens.", len(pick.events), cost.InputReserve, cost.OutputReserve)
	res, err := w.db.ReserveAICall(ctx, w.id, lane, request, s.MaxTokensPerDay, cost.WireBytes, cost.InputReserve, cost.OutputReserve)
	if errors.Is(err, store.ErrTokenBudget) {
		return result, "", waitDay()
	}
	if err != nil {
		return result, "", err
	}
	*st = request
	result, err = review(outbound.WithNativeReservation(callCtx, cost), provider, dir, pick.events, output, pick.population, pick.similar)
	settle, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	ledgerErr := w.db.SettleAICall(settle, res.ID, result.Usage.Input, result.Usage.Output, result.Usage.Known)
	finish()
	if ledgerErr != nil {
		return result, model, ledgerErr
	}
	st.Tokens += int64(result.TokensUsed)
	if ctx.Err() != nil {
		return result, model, ctx.Err()
	}
	current, loadErr := w.load(w.path)
	if loadErr != nil || current != s {
		if e := w.health(ctx, *st, "Configuration changed", "Review cancelled. Evidence remains queued under the current settings."); e != nil {
			return result, model, e
		}
		return result, model, errConfigChanged
	}
	if err != nil {
		title, detail := "Provider unavailable", "Model request failed. The evidence remains queued."
		switch {
		case errors.Is(err, aiwatch.ErrResponse):
			title, detail = "Response rejected", "The response failed its evidence or format checks."
		case errors.Is(err, outbound.ErrAuth):
			title, detail = "Needs setup", "The provider rejected its service key."
		case callCtx.Err() != nil:
			detail = "Model request timed out. Evidence remains queued."
		}
		return result, model, deferFailure(title, detail, true)
	}
	st.LastReview, st.RetryAt, st.ConsecutiveFailures = w.now().UTC(), time.Time{}, 0
	return result, model, nil
}
