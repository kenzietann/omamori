package hostmonitor

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/aiwatch"
	"github.com/kenzietann/omamori/internal/outbound"
	"github.com/kenzietann/omamori/internal/store"
	"github.com/kenzietann/omamori/internal/watchconfig"
)

type fixtureProvider struct {
	calls int
	reply string
}

func (p *fixtureProvider) NativeRequestCost(req outbound.SafeRequest) (outbound.RequestCost, error) {
	return outbound.WireCost(1024, 2, req.Request().MaxOutputTokens)
}
func (p *fixtureProvider) Name() string { return "fixture" }
func (p *fixtureProvider) Send(_ context.Context, req outbound.SafeRequest) (outbound.Response, error) {
	p.calls++
	if len(req.Request().Tools) > 0 {
		return outbound.Response{}, errors.New("unexpected tools")
	}
	return outbound.Response{Text: p.reply, TokensUsed: 144, Usage: outbound.TokenUsage{Input: 120, Output: 24, Known: true}}, nil
}
func fixture(t *testing.T) (*worker, *store.HostState, *watchconfig.Settings, *fixtureProvider, *time.Time) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "demo.sqlite")
	db, err := store.Open(t.Context(), store.Config{Driver: "sqlite", DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	now := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	state := store.HostState{RunID: store.HostRunID("fixture", "journal"), Host: "fixture", Source: "journal", Updated: now, State: "ready"}
	state, err = db.CommitHost(t.Context(), state, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	config := watchconfig.Default()
	p := &fixtureProvider{reply: `{"findings":[]}`}
	w := newWorker(db, state.RunID, path)
	w.load = func(string) (watchconfig.Settings, error) { return config, nil }
	w.now = func() time.Time { return now }
	w.resolve = func(context.Context, string, watchconfig.Settings) (outbound.Provider, string, error) {
		return p, "fixture-model", nil
	}
	return w, &state, &config, p, &now
}
func insert(t *testing.T, w *worker, st *store.HostState, ids ...string) {
	t.Helper()
	now := w.now()
	var events []store.HostRecord
	for i, id := range ids {
		events = append(events, store.HostRecord{Event: store.Event{ID: id, Time: now.Add(time.Duration(i) * time.Millisecond), Source: "journal", Ref: "journal:" + id, Fields: map[string]string{"process": "demo-helper", "command": "/opt/demo/helper --inspect", "action": "process_observation"}}})
	}
	st.Updated = now
	next, err := w.db.CommitHost(t.Context(), *st, events, nil)
	if err != nil {
		t.Fatal(err)
	}
	*st = next
}
func TestRuleSilentModelFindingToInboxCaseAndNotification(t *testing.T) {
	w, st, _, p, _ := fixture(t)
	insert(t, w, st, "e1")
	p.reply = `{"findings":[{"category":"process","relation":"single","evidence":[{"event":"e1","field":"process","value":"demo-helper"},{"event":"e1","field":"command","value":"/opt/demo/helper --inspect"}]}]}`
	ctx := t.Context()
	if err := w.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := w.db.AIState(ctx, w.id)
	if err != nil || s.Windows != 1 || s.Findings != 1 || s.Cursor != 1 || s.Tokens != 144 || p.calls != 1 {
		t.Fatal(s, p.calls, err)
	}
	inbox, n, err := w.db.AIInbox(ctx, w.id, 10, 0)
	if err != nil || len(inbox) != 1 || inbox[0].Origin != "ai" || n != 1 || inbox[0].Alert.EventIDs[0] != "e1" {
		t.Fatal(inbox, n, err)
	}
	noticeCount := 0
	w.deliver = func(_ context.Context, _ string, _ watchconfig.Settings, n int, severity string) string {
		noticeCount += n
		if severity != "medium" {
			t.Fatal(severity)
		}
		return "desktop submitted"
	}
	w.notices(ctx)
	w.notices(ctx)
	if noticeCount != 1 {
		t.Fatal("duplicate or lost delivery", noticeCount)
	}
	item, _, _ := w.db.AIInbox(ctx, w.id, 10, 0)
	if item[0].Delivery != "desktop submitted" {
		t.Fatal(item[0].Delivery)
	}
	c, err := w.db.CreateCase(ctx, store.CaseInput{Title: "Investigate sample"})
	if err != nil {
		t.Fatal(err)
	}
	if err = w.db.AddCaseAlert(ctx, c.ID, w.id, item[0].Alert.ID); err != nil {
		t.Fatal(err)
	}
	link, err := w.db.Timeline(ctx, store.Query{CaseID: c.ID})
	if err != nil || len(link) != 2 {
		t.Fatal(link, err)
	}
	for i := 0; i < 2; i++ {
		if err = w.db.AcknowledgeAI(ctx, w.id, item[0].Alert.ID); err != nil {
			t.Fatal(err)
		}
	}
	_, n, _ = w.db.AIInbox(ctx, w.id, 10, 0)
	if n != 0 {
		t.Fatal("ack did not persist")
	}
}

func TestProviderFailureDoesNotBlockIngestOrSpendUnlimitedAttempts(t *testing.T) {
	w, st, c, p, now := fixture(t)
	c.MaxPerHour = 1
	insert(t, w, st, "e1")
	p.reply = `{"findings":[{"category":"process","relation":"single","evidence":[{"event":"invented","field":"command","value":"bad"}]}]}`
	if err := w.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, _ := w.db.AIState(t.Context(), w.id)
	if state.Cursor != 0 || state.Failed != 1 || state.State != "Response rejected" || len(state.Attempts) != 1 {
		t.Fatal(state)
	}
	*now = now.Add(2 * time.Minute)
	insert(t, w, st, "e2")
	restarted := newWorker(w.db, w.id, w.path)
	restarted.resolve, restarted.load, restarted.now = w.resolve, w.load, w.now
	if err := restarted.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, _ = w.db.AIState(t.Context(), w.id)
	if state.State != "Rate limited" || p.calls != 1 || st.Events != 2 {
		t.Fatal(state, p.calls)
	}
	*now = now.Add(time.Hour)
	p.reply = `{"findings":[]}`
	if err := restarted.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, _ = w.db.AIState(t.Context(), w.id)
	if state.Cursor != 2 || state.Reviewed != 2 || p.calls != 2 {
		t.Fatal(state, p.calls)
	}
}
func TestRemoteFenceAndPause(t *testing.T) {
	w, st, c, p, now := fixture(t)
	insert(t, w, st, "old")
	*now = now.Add(time.Minute)
	c.Provider, c.Model, c.RemoteSince = "openai", "fixture", *now
	c.RemoteConsent = "synthetic grant"
	if err := w.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if p.calls != 0 {
		t.Fatal("sent old evidence to remote")
	}
	insert(t, w, st, "new")
	if err := w.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	status, _ := w.db.AIState(t.Context(), w.id)
	if status.Reviewed != 1 || status.Unreviewed != 1 || status.Cursor != 2 {
		t.Fatal(status)
	}
	c.Enabled = false
	insert(t, w, st, "paused")
	if err := w.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	status, _ = w.db.AIState(t.Context(), w.id)
	if status.State != "Paused" || status.Cursor != 3 || p.calls != 1 {
		t.Fatal(status, p.calls)
	}
}
func TestConfigurationChangeAbortsInflightReview(t *testing.T) {
	w, st, c, _, _ := fixture(t)
	insert(t, w, st, "e1")
	var paused atomic.Bool
	orig := *c
	w.load = func(string) (watchconfig.Settings, error) { s := orig; s.Enabled = !paused.Load(); return s, nil }
	w.review = func(ctx context.Context, _ outbound.Provider, _ string, _ []store.Event, _ int, _ int, _ map[string]int) (aiwatch.Result, error) {
		paused.Store(true)
		select {
		case <-ctx.Done():
			return aiwatch.Result{}, ctx.Err()
		case <-time.After(3 * time.Second):
			return aiwatch.Result{}, fmt.Errorf("cancellation was not observed")
		}
	}
	if err := w.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	s, _ := w.db.AIState(t.Context(), w.id)
	if s.Cursor != 0 || s.Findings != 0 || !strings.Contains(s.State, "changed") {
		t.Fatal(s)
	}
}

func TestSampleReservesRoomForUnmatchedAndNewEvidence(t *testing.T) {
	win := store.AIWindow{End: 200}
	for i := range 200 {
		f := map[string]string{"service": "sys", "message": "routine"}
		if i == 182 {
			f = map[string]string{"process": "odd", "command": "/tmp/fixture"}
		}
		win.Records = append(win.Records, store.AIRecord{Ordinal: int64(i + 1), Prior: i < 4, RuleMatch: i >= 4 && i <= 80, Event: store.Event{ID: fmt.Sprint(i), Fields: f}})
	}
	s := selectSample(win)
	if len(s.events) != aiwatch.MaxEvents || !s.fresh["182"] || len(s.fresh) != aiwatch.MaxEvents-4 {
		t.Fatal(s.fresh)
	}
}

func TestPrunedPendingRecordsAreAccountedAndPausedOverlapStaysLocal(t *testing.T) {
	w, st, c, p, now := fixture(t)
	ctx := t.Context()
	insert(t, w, st, "old")
	_, err := w.db.PruneHost(ctx, w.id, now.Add(time.Hour), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	state, err := w.db.AIState(ctx, w.id)
	if err != nil || state.Cursor != 1 || state.Unreviewed != 1 || p.calls != 0 {
		t.Fatal(state, p.calls, err)
	}
	*st, err = w.db.HostState(ctx, w.id)
	if err != nil {
		t.Fatal(err)
	}
	c.Enabled = false
	insert(t, w, st, "paused")
	if err = w.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	c.Enabled = true
	insert(t, w, st, "live")
	w.review = func(_ context.Context, _ outbound.Provider, _ string, events []store.Event, _ int, _ int, _ map[string]int) (aiwatch.Result, error) {
		if len(events) != 1 || events[0].ID != "live" {
			t.Fatalf("unexpected paused context %+v", events)
		}
		return aiwatch.Result{}, nil
	}
	if err = w.cycle(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestEmptyNativePacketConsumesNoProviderBudget(t *testing.T) {
	w, st, _, p, _ := fixture(t)
	now := w.now()
	_, err := w.db.CommitHost(t.Context(), *st, []store.HostRecord{{Event: store.Event{ID: "opaque", Time: now, Source: "journal", Ref: "fixture:1", Fields: map[string]string{"raw.vendor": "example"}}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.resolve = func(context.Context, string, watchconfig.Settings) (outbound.Provider, string, error) {
		t.Fatal("empty packet contacted a provider")
		return nil, "", nil
	}
	if err = w.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	s, err := w.db.AIState(t.Context(), w.id)
	if err != nil || s.Cursor != 1 || s.Unreviewed != 1 || s.Failed != 0 || len(s.Attempts) != 0 || p.calls != 0 {
		t.Fatal(s, err)
	}
}

func TestPauseAndResumeBetweenPolls(t *testing.T) {
	w, st, c, _, now := fixture(t)
	ctx := t.Context()
	if err := w.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	insert(t, w, st, "during_pause")
	*now = now.Add(3 * time.Second)
	c.ResumeSince = *now
	c.Revision = 2
	insert(t, w, st, "after_resume")
	var ids []string
	w.review = func(_ context.Context, _ outbound.Provider, _ string, events []store.Event, _ int, _ int, _ map[string]int) (aiwatch.Result, error) {
		for _, e := range events {
			ids = append(ids, e.ID)
		}
		return aiwatch.Result{}, nil
	}
	if err := w.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != "after_resume" {
		t.Fatal(ids)
	}
}

func TestPauseSkipsResolutionAndSpendAcrossRestart(t *testing.T) {
	w, host, settings, _, _ := fixture(t)
	settings.Enabled = false
	insert(t, w, host, "while-paused")
	w.resolve = func(context.Context, string, watchconfig.Settings) (outbound.Provider, string, error) {
		t.Fatal("paused review tried to discover or load a model")
		return nil, "", nil
	}
	for i := 0; i < 2; i++ {
		next := newWorker(w.db, w.id, w.path)
		next.resolve, next.now, next.load = w.resolve, w.now, w.load
		if err := next.cycle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	day, err := w.db.AIDailyUsage(t.Context(), w.now())
	if err != nil || day.Calls != 0 || day.Charged() != 0 {
		t.Fatal(day, err)
	}
	st, err := w.db.AIState(t.Context(), w.id)
	if err != nil || st.State != "Paused" || st.Cursor != 1 || st.Reviewed != 0 {
		t.Fatal(st.State, st.Cursor, st.Reviewed, err)
	}
	if _, err = w.db.GetEvent(t.Context(), w.id, "while-paused"); err != nil {
		t.Fatal(err)
	}
}

func TestDailyCapLeavesEvidencePendingAndSettlesRejectedResponse(t *testing.T) {
	w, host, settings, p, now := fixture(t)
	settings.MaxTokensPerDay = 12
	insert(t, w, host, "e1")
	if err := w.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, err := w.db.AIState(t.Context(), w.id)
	if err != nil || state.State != "Daily token limit" || state.Cursor != 0 || p.calls != 0 || state.RetryAt.Hour() != 0 {
		t.Fatal(state.State, state.Cursor, p.calls, state.RetryAt, err)
	}
	day, err := w.db.AIDailyUsage(t.Context(), *now)
	if err != nil || day.Calls != 0 {
		t.Fatal(day, err)
	}
	settings.MaxTokensPerDay = 12000
	settings.Revision++
	p.reply = "invalid"
	if err = w.cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, err = w.db.AIState(t.Context(), w.id)
	if err != nil || state.State != "Response rejected" || state.Cursor != 0 {
		t.Fatal(state.State, state.Cursor, err)
	}
	day, err = w.db.AIDailyUsage(t.Context(), *now)
	if err != nil || day.Measured != 1 || day.Input != 120 || day.Output != 24 || day.Pending != 0 || p.calls != 1 {
		t.Fatal(day, p.calls, err)
	}
}
