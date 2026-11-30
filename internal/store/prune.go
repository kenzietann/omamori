package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// The initial snapshot is a preview. Removed counts are actual committed changes
// and can differ if another operator attaches an alert after the preview.
type PruneSummary struct {
	EligibleEvents, EligibleAlerts, KeptCaseAlerts, KeptLinkedEvents int64
	RemovedEvents, RemovedAlerts                                     int64
	WALBusy                                                          bool
}

const prunePageSize = 100

// Normalized alerts have UTC RFC3339Nano times in JSON. Pad their fractional
// part to nine digits for an exact chronological comparison, including times
// in the same microsecond. An absent end time is retained conservatively.
const lastKey = "COALESCE(substr(replace(rtrim(json_extract(a.document,'$.last'),'Z'),'.','') || '000000000',1,28),'9999')"
const oldNativeAlert = "a.alert_time<? AND " + lastKey + "<?"
const caseLinked = "EXISTS(SELECT 1 FROM omamori_case_alerts c WHERE c.run_id=a.run_id AND c.alert_id=a.alert_id)"
const remainsLinked = "EXISTS(SELECT 1 FROM omamori_alert_events l JOIN omamori_alerts a ON a.run_id=l.run_id AND a.alert_id=l.alert_id WHERE l.run_id=e.run_id AND l.event_id=e.event_id AND (a.alert_time>=? OR " + lastKey + ">=? OR " + caseLinked + "))"

// PruneHost touches one native run. A bounded write transaction selects and removes
// its records while SQLite excludes concurrent case linkage and collector writes.
func (db *DB) PruneHost(ctx context.Context, id string, cutoff time.Time, apply bool, progress func(PruneSummary)) (PruneSummary, error) {
	var sum PruneSummary
	if db.driver != "sqlite" || !strings.HasPrefix(id, "host_") || !identifier.MatchString(id) || !validTime(cutoff) {
		return sum, ErrInvalid
	}
	tx, err := db.sql.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return sum, dbError(ctx, err)
	}
	defer tx.Rollback()
	var mode string
	if err = tx.QueryRowContext(ctx, "SELECT mode FROM omamori_runs WHERE id=?", id).Scan(&mode); err != nil {
		return sum, dbError(ctx, err)
	}
	if mode != HostMode {
		return sum, ErrInvalid
	}
	n := cutoff.UnixNano()
	last := cutoff.UTC().Format("2006-01-02T15:04:05") + fmt.Sprintf("%09d", cutoff.Nanosecond())
	for _, count := range []struct {
		into  *int64
		where string
		args  []any
	}{
		{&sum.EligibleAlerts, "FROM omamori_alerts a WHERE a.run_id=? AND " + oldNativeAlert + " AND NOT " + caseLinked, []any{id, n, last}},
		{&sum.KeptCaseAlerts, "FROM omamori_alerts a WHERE a.run_id=? AND " + oldNativeAlert + " AND " + caseLinked, []any{id, n, last}},
		{&sum.EligibleEvents, "FROM omamori_events e WHERE e.run_id=? AND e.event_time<? AND NOT " + remainsLinked, []any{id, n, n, last}},
		{&sum.KeptLinkedEvents, "FROM omamori_events e WHERE e.run_id=? AND e.event_time<? AND " + remainsLinked, []any{id, n, n, last}},
	} {
		if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) "+count.where, count.args...).Scan(count.into); err != nil {
			return sum, dbError(ctx, err)
		}
	}
	if err = tx.Commit(); err != nil {
		return sum, dbError(ctx, err)
	}
	if progress != nil {
		progress(sum)
	}
	if !apply {
		return sum, nil
	}
	for {
		events, alerts, err := db.prunePage(ctx, id, n, last)
		if err != nil {
			return sum, err
		}
		if events+alerts == 0 {
			break
		}
		sum.RemovedAlerts += int64(alerts)
		sum.RemovedEvents += int64(events)
		if progress != nil {
			progress(sum)
		}
	}
	// Return WAL space when possible. A reader with an older snapshot can keep
	// it pinned; the deletions above remain committed and can be retried.
	var busy, log, done int
	if err := db.sql.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &log, &done); err != nil {
		return sum, dbError(ctx, err)
	}
	sum.WALBusy = busy != 0
	return sum, nil
}

func (db *DB) prunePage(ctx context.Context, id string, n int64, last string) (int, int, error) {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, dbError(ctx, err)
	}
	defer tx.Rollback()
	alerts, err := readPruneIDs(ctx, tx, "SELECT a.alert_id FROM omamori_alerts a WHERE a.run_id=? AND "+oldNativeAlert+" AND NOT "+caseLinked+" ORDER BY a.alert_time,a.alert_id LIMIT ?", id, n, last, prunePageSize)
	if err != nil {
		return 0, 0, err
	}
	if err := removePrunedRows(ctx, tx, id, alerts, "alert_id", "omamori_alert_events", "omamori_alert_fields", "omamori_alerts"); err != nil {
		return 0, 0, err
	}
	events, err := readPruneIDs(ctx, tx, "SELECT e.event_id FROM omamori_events e WHERE e.run_id=? AND e.event_time<? AND NOT EXISTS(SELECT 1 FROM omamori_alert_events l WHERE l.run_id=e.run_id AND l.event_id=e.event_id) ORDER BY e.event_time,e.event_id LIMIT ?", id, n, prunePageSize)
	if err != nil {
		return 0, 0, err
	}
	if err := removePrunedRows(ctx, tx, id, events, "event_id", "omamori_event_fields", "omamori_host_candidates", "omamori_events"); err != nil {
		return 0, 0, err
	}
	if len(events)+len(alerts) == 0 {
		return 0, 0, nil
	}
	if err := updateAfterPrune(ctx, tx, id, len(events), len(alerts), time.Time{}, false); err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, dbError(ctx, err)
	}
	return len(events), len(alerts), nil
}

func readPruneIDs(ctx context.Context, q *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, dbError(ctx, err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, dbError(ctx, err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, dbError(ctx, err)
	}
	return keys, nil
}
func removePrunedRows(ctx context.Context, tx *sql.Tx, id string, keys []string, field string, tables ...string) error {
	if len(keys) == 0 {
		return nil
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")
	args := make([]any, 1, len(keys)+1)
	args[0] = id
	for _, k := range keys {
		args = append(args, k)
	}
	for _, table := range tables {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE run_id=? AND "+field+" IN ("+marks+")", args...); err != nil {
			return dbError(ctx, err)
		}
	}
	return nil
}

func updateAfterPrune(ctx context.Context, tx *sql.Tx, id string, events, alerts int, at time.Time, diagnostic bool) error {
	// Invalidate an in-flight history evaluation, preserving its durable cursor
	// and lifetime collection counters. A collector with that version retries.
	var version int64
	var doc string
	if err := tx.QueryRowContext(ctx, "SELECT version,document FROM omamori_host_state WHERE run_id=?", id).Scan(&version, &doc); err != nil {
		return dbError(ctx, err)
	}
	var state HostState
	if json.Unmarshal([]byte(doc), &state) != nil || state.RunID != id || state.Version != version {
		return ErrDatabase
	}
	state.Version++
	if !at.IsZero() {
		state.Retention.ReclaimedEvents += int64(events)
		state.Retention.LastReclaimed = at
		if diagnostic {
			state.Retention.ReclaimedDiagnostics += int64(events)
		}
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return ErrDatabase
	}
	if _, err := tx.ExecContext(ctx, "UPDATE omamori_host_state SET version=?,document=? WHERE run_id=?", state.Version, string(encoded), id); err != nil {
		return dbError(ctx, err)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE omamori_runs SET event_count=event_count-?,alert_count=alert_count-? WHERE id=? AND mode=?", events, alerts, id, HostMode); err != nil {
		return dbError(ctx, err)
	}
	return nil
}

// SQLiteUsedBytes excludes fully reusable pages left by retention. The collector
// still accounts for the WAL separately and independently checks filesystem space.
func (db *DB) SQLiteUsedBytes(ctx context.Context) (int64, error) {
	if db.driver != "sqlite" {
		return 0, ErrInvalid
	}
	var size int64
	if err := db.sql.QueryRowContext(ctx, "SELECT (page_count-freelist_count)*page_size FROM pragma_page_count,pragma_freelist_count,pragma_page_size").Scan(&size); err != nil {
		return 0, dbError(ctx, err)
	}
	if size < 0 {
		return 0, ErrDatabase
	}
	return size, nil
}
