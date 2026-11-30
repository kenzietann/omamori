package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/nativereview"
)

const (
	AIWindowLimit = 1024
	aiQueueLimit  = nativereview.MaxPopulation
	aiOverlap     = 4
)

// Cursor counts native ingestion order, independently of source timestamp and
// retention. A provider failure never advances it. Counters describe sampled
// evidence, not a claim that every incoming record was inspected by a model.
type AIState struct {
	Activity                                                        nativereview.ActivitySketch
	LastReviewLane, WorkflowGrant                                   string
	WorkflowFence, WorkflowSourceFence                              int64
	LocalWindows, LocalRecords                                      int64
	AuditReviews, SignalReviews                                     int64
	LastLocalCheck                                                  time.Time
	WorkflowReviews, WorkflowReviewed                               int64
	OverlapIDs                                                      []string
	Grant                                                           string
	PolicyRevision                                                  uint64
	Windowed                                                        int64
	EvidenceExpired                                                 int64
	Cursor, Reviewed, Unreviewed, Windows, Findings, Tokens, Failed int64
	State, Detail, Provider, Model                                  string
	Updated, LastReview, LastAttempt, RetryAt                       time.Time
	Attempts                                                        []int64
	ConsecutiveFailures                                             int
}

type AIRecord struct {
	Observed         int64
	Ordinal          int64
	Event            Event
	RuleMatch, Prior bool
	NativeCandidate  bool
	Similar          int
}
type AIWindow struct {
	OmittedBehaviors int
	Population       int
	Start, End       int64
	Records          []AIRecord
}
type AIFinding struct {
	Alert               Alert
	Reason, Fingerprint string
}
type InboxFinding struct {
	Alert                                     Alert
	Origin, Provider, Model, Reason, Delivery string
	Created                                   time.Time
	Acknowledged                              bool
}

func (db *DB) queueNativeAI(ctx context.Context, tx *sql.Tx, s HostState, events []Event, alerts []Alert) error {
	// A v3 stream starts at its upgrade boundary. Historical events aren't
	// exported simply because the operator installed a newer collector.
	var exists int
	err := tx.QueryRowContext(ctx, db.bind("SELECT 1 FROM omamori_ai_state WHERE run_id=?"), s.RunID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		initial := AIState{Cursor: s.Events, State: "starting", Detail: "Waiting for the background AI worker", Updated: s.Updated}
		doc, _ := json.Marshal(initial)
		if _, err = tx.ExecContext(ctx, db.bind("INSERT INTO omamori_ai_state(run_id,position,document) VALUES(?,?,?)"), s.RunID, s.Events, string(doc)); err != nil {
			return dbError(ctx, err)
		}
	} else if err != nil {
		return dbError(ctx, err)
	}
	if len(events) > 0 {
		stmt, err := tx.PrepareContext(ctx, db.bind("INSERT INTO omamori_ai_queue(run_id,ordinal,event_id,observed_ns) VALUES(?,?,?,?)"))
		if err != nil {
			return dbError(ctx, err)
		}
		defer stmt.Close()
		for i, e := range events {
			if _, err := stmt.ExecContext(ctx, s.RunID, s.Events+int64(i)+1, e.ID, s.Updated.UnixNano()); err != nil {
				return dbError(ctx, err)
			}
		}
		if _, err := tx.ExecContext(ctx, db.bind("DELETE FROM omamori_ai_queue WHERE run_id=? AND ordinal<=?"), s.RunID, s.Events+int64(len(events))-aiQueueLimit); err != nil {
			return dbError(ctx, err)
		}
	}
	for _, a := range alerts {
		if err := db.addInbox(ctx, tx, s.RunID, a, "rule", "", "", a.Title, hash(a.Rule+"\x00"+a.Level+"\x00"+fieldText(a.Group)), s.Updated); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) addInbox(ctx context.Context, tx *sql.Tx, id string, a Alert, origin, provider, model, reason, fingerprint string, now time.Time) error {
	_, err := tx.ExecContext(ctx, db.bind("INSERT INTO omamori_ai_inbox(run_id,alert_id,origin,provider,model,reason,fingerprint,created_ns,acknowledged_ns,delivery) VALUES(?,?,?,?,?,?,?,?,0,?)"), id, a.ID, origin, provider, model, cleanText(reason), fingerprint, now.UnixNano(), "queued")
	if err != nil {
		return dbError(ctx, err)
	}
	return nil
}

func (db *DB) AISchemaReady(ctx context.Context) (bool, error) {
	var version int
	err := db.sql.QueryRowContext(ctx, "SELECT MAX(version) FROM omamori_schema").Scan(&version)
	if err != nil {
		return false, dbError(ctx, err)
	}
	return version >= 4, nil
}

func (db *DB) AIState(ctx context.Context, id string) (AIState, error) {
	var body string
	var cursor int64
	err := db.sql.QueryRowContext(ctx, db.bind("SELECT position,document FROM omamori_ai_state WHERE run_id=?"), id).Scan(&cursor, &body)
	if err != nil {
		return AIState{}, dbError(ctx, err)
	}
	var state AIState
	if json.Unmarshal([]byte(body), &state) != nil || state.Cursor != cursor || cursor < 0 {
		return AIState{}, ErrDatabase
	}
	return state, nil
}

func (db *DB) writeAIState(ctx context.Context, target executor, id string, expected int64, s AIState) error {
	doc, err := json.Marshal(s)
	if err != nil {
		return ErrInvalid
	}
	r, err := target.ExecContext(ctx, db.bind("UPDATE omamori_ai_state SET position=?,document=? WHERE run_id=? AND position=?"), s.Cursor, string(doc), id, expected)
	if err != nil {
		return dbError(ctx, err)
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		return ErrConflict
	}
	return nil
}

// The daemon's collector lock also grants ownership of its one AI worker.
func (db *DB) SetAIState(ctx context.Context, id string, s AIState) error {
	return db.writeAIState(ctx, db.sql, id, s.Cursor, s)
}

func (db *DB) AIQueueDepth(ctx context.Context, id string, cursor int64) (int64, error) {
	var n int64
	if err := db.sql.QueryRowContext(ctx, db.bind("SELECT COUNT(*) FROM omamori_ai_queue WHERE run_id=? AND ordinal>?"), id, cursor).Scan(&n); err != nil {
		return 0, dbError(ctx, err)
	}
	return n, nil
}

// FinishAI atomically records checked findings and closes this window. The model
// is never called inside the write transaction; ordinary collection continues.
func (db *DB) FinishAI(ctx context.Context, id string, expected int64, s AIState, findings []AIFinding) (AIState, error) {
	if s.Cursor <= expected || len(findings) > 32 {
		return AIState{}, ErrInvalid
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return AIState{}, dbError(ctx, err)
	}
	defer tx.Rollback()
	var added int64
	for _, f := range findings {
		a, err := normalizeAlert(f.Alert, nil)
		if err != nil || len(a.EventIDs) == 0 || !strings.HasPrefix(a.Rule, "ai_watch_") {
			return AIState{}, ErrInvalid
		}
		found, err := db.hostRecordExists(ctx, tx, id, a.ID, true)
		if err != nil {
			return AIState{}, err
		}
		if found {
			continue
		}
		for _, eid := range a.EventIDs {
			found, err = db.hostRecordExists(ctx, tx, id, eid, false)
			if err != nil {
				return AIState{}, err
			}
			if !found {
				break
			}
		}
		if !found {
			s.EvidenceExpired++
			continue
		} // Explicit evidence retention can race an in-flight request.
		if err := db.insertRecords(ctx, tx, id, nil, []Alert{a}); err != nil {
			return AIState{}, err
		}
		if err := db.addInbox(ctx, tx, id, a, "ai", s.Provider, s.Model, f.Reason, f.Fingerprint, s.Updated); err != nil {
			return AIState{}, err
		}
		added++
	}
	if added > 0 {
		_, err = tx.ExecContext(ctx, db.bind("UPDATE omamori_runs SET alert_count=alert_count+? WHERE id=?"), added, id)
		if err != nil {
			return AIState{}, dbError(ctx, err)
		}
	}
	s.Findings += added
	if err := db.writeAIState(ctx, tx, id, expected, s); err != nil {
		return AIState{}, err
	}
	if err := tx.Commit(); err != nil {
		return AIState{}, dbError(ctx, err)
	}
	return s, nil
}

func (db *DB) AIInbox(ctx context.Context, id string, limit, offset int) ([]InboxFinding, int64, error) {
	if limit < 1 || limit > 100 || offset < 0 || offset > 1_000_000 {
		return nil, 0, ErrInvalid
	}
	unread, err := db.AIUnread(ctx, id)
	if err != nil {
		return nil, 0, err
	}
	rows, err := db.sql.QueryContext(ctx, db.bind(`SELECT a.document,i.origin,i.provider,i.model,i.reason,i.delivery,i.created_ns,i.acknowledged_ns FROM omamori_ai_inbox i JOIN omamori_alerts a ON a.run_id=i.run_id AND a.alert_id=i.alert_id WHERE i.run_id IN (?,?) ORDER BY i.created_ns DESC,i.run_id,i.alert_id LIMIT ? OFFSET ?`), id, WorkflowRunID(id), limit, offset)
	if err != nil {
		return nil, 0, dbError(ctx, err)
	}
	defer rows.Close()
	var out []InboxFinding
	for rows.Next() {
		var item InboxFinding
		var body string
		var created, ack int64
		if err := rows.Scan(&body, &item.Origin, &item.Provider, &item.Model, &item.Reason, &item.Delivery, &created, &ack); err != nil || json.Unmarshal([]byte(body), &item.Alert) != nil {
			return nil, 0, ErrDatabase
		}
		item.Created = time.Unix(0, created).UTC()
		item.Acknowledged = ack != 0
		if item.Delivery == "queued" && time.Since(item.Created) > 15*time.Minute {
			item.Delivery = "inbox only (notice window elapsed)"
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, dbError(ctx, err)
	}
	return out, unread, nil
}

func (db *DB) AcknowledgeAI(ctx context.Context, id, alert string) error {
	if !identifier.MatchString(alert) {
		return ErrInvalid
	}
	res, err := db.sql.ExecContext(ctx, db.bind("UPDATE omamori_ai_inbox SET acknowledged_ns=CASE WHEN acknowledged_ns=0 THEN ? ELSE acknowledged_ns END WHERE run_id=(SELECT run_id FROM omamori_ai_inbox WHERE run_id IN (?,?) AND alert_id=? LIMIT 1) AND alert_id=?"), time.Now().UTC().UnixNano(), id, WorkflowRunID(id), alert, alert)
	if err != nil {
		return dbError(ctx, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (db *DB) ClaimNotices(ctx context.Context, id, minLevel string, now time.Time) ([]string, string, error) {
	ranked := []string{"informational", "low", "medium", "high", "critical"}
	minimum := slices.Index(ranked, minLevel)
	if minimum < 0 {
		return nil, "", ErrInvalid
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", dbError(ctx, err)
	}
	defer tx.Rollback()
	// Select eligible severities before the row limit so a flood of low
	// alerts cannot crowd an urgent rule match out of the delivery queue.
	args := []any{id, WorkflowRunID(id), now.Add(-15 * time.Minute).UnixNano()}
	for _, level := range ranked[minimum:] {
		args = append(args, level)
	}
	marks := strings.TrimRight(strings.Repeat("?,", len(ranked)-minimum), ",")
	rows, err := tx.QueryContext(ctx, db.bind("SELECT i.run_id,i.alert_id,a.level,i.fingerprint FROM omamori_ai_inbox i JOIN omamori_alerts a ON a.run_id=i.run_id AND a.alert_id=i.alert_id WHERE i.run_id IN (?,?) AND i.acknowledged_ns=0 AND i.delivery='queued' AND i.created_ns>=? AND a.level IN ("+marks+") ORDER BY CASE a.level WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,i.created_ns DESC LIMIT 250"), args...)
	if err != nil {
		return nil, "", dbError(ctx, err)
	}
	type pending struct{ run, id, level, key string }
	var notices []pending
	for rows.Next() {
		var n pending
		if err := rows.Scan(&n.run, &n.id, &n.level, &n.key); err != nil {
			rows.Close()
			return nil, "", dbError(ctx, err)
		}
		notices = append(notices, n)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, "", dbError(ctx, err)
	}
	var ids []string
	highest := minimum
	for _, n := range notices {
		var seen int
		err := tx.QueryRowContext(ctx, db.bind("SELECT 1 FROM omamori_ai_inbox WHERE run_id=? AND fingerprint=? AND created_ns>=? AND (delivery='dispatching' OR delivery LIKE '%submitted%') LIMIT 1"), n.run, n.key, now.Add(-5*time.Minute).UnixNano()).Scan(&seen)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, "", dbError(ctx, err)
		}
		next := "dispatching"
		if seen > 0 {
			next = "grouped with recent notification"
		} else {
			ids = append(ids, n.id)
			highest = max(highest, slices.Index(ranked, n.level))
		}
		if _, err := tx.ExecContext(ctx, db.bind("UPDATE omamori_ai_inbox SET delivery=? WHERE run_id=? AND alert_id=? AND delivery='queued'"), next, n.run, n.id); err != nil {
			return nil, "", dbError(ctx, err)
		}
	}
	return ids, ranked[highest], tx.Commit()
}
func (db *DB) FinishNotices(ctx context.Context, id string, ids []string, status string) error {
	if len(ids) == 0 {
		return nil
	}
	if len(status) > 120 {
		return fmt.Errorf("%w: notification status", ErrInvalid)
	}
	marks := strings.TrimRight(strings.Repeat("?,", len(ids)), ",")
	args := []any{status, id, WorkflowRunID(id)}
	for _, key := range ids {
		args = append(args, key)
	}
	_, err := db.sql.ExecContext(ctx, db.bind("UPDATE omamori_ai_inbox SET delivery=? WHERE run_id IN (?,?) AND delivery='dispatching' AND alert_id IN ("+marks+")"), args...)
	if err != nil {
		return dbError(ctx, err)
	}
	return nil
}

func (db *DB) AIHead(ctx context.Context, id string, cursor int64) (int64, error) {
	return aiHead(ctx, db.sql, db.bind, id, cursor)
}

// HostState.Events is the lifetime ingestion watermark. The queue can be empty
// because retention removed pending evidence, even when newer ordinals exist.
func aiHead(ctx context.Context, q executor, bind func(string) string, id string, cursor int64) (int64, error) {
	var data string
	if err := q.QueryRowContext(ctx, bind("SELECT document FROM omamori_host_state WHERE run_id=?"), id).Scan(&data); err != nil {
		return 0, dbError(ctx, err)
	}
	var s HostState
	if json.Unmarshal([]byte(data), &s) != nil || s.RunID != id || s.Events < cursor {
		return 0, ErrDatabase
	}
	return s.Events, nil
}

func (db *DB) AIUnread(ctx context.Context, id string) (int64, error) {
	var n int64
	if err := db.sql.QueryRowContext(ctx, db.bind("SELECT COUNT(*) FROM omamori_ai_inbox WHERE run_id IN (?,?) AND acknowledged_ns=0"), id, WorkflowRunID(id)).Scan(&n); err != nil {
		return 0, dbError(ctx, err)
	}
	return n, nil
}

// RecoverNotices runs once under the collector's exclusive lock. A crash after
// submission creates ambiguity at the OS/webhook; disclose it without replay.
func (db *DB) RecoverNotices(ctx context.Context, id string) error {
	_, err := db.sql.ExecContext(ctx, db.bind("UPDATE omamori_ai_inbox SET delivery='submission unconfirmed after restart' WHERE run_id IN (?,?) AND delivery='dispatching'"), id, WorkflowRunID(id))
	if err != nil {
		return dbError(ctx, err)
	}
	return nil
}
