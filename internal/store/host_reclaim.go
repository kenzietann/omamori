package store

import (
	"context"
	"database/sql"
	"time"
)

const HostReclaimPageSize = 512

type HostReclaimFilter struct {
	Before, KeepRuleInputsSince time.Time
	After                       HostReclaimPosition
	OldMacDiagnostics           bool
}

type HostReclaimPosition struct {
	Time    int64
	EventID string
}

type HostReclaimPage struct {
	Removed int
	Last    HostReclaimPosition
}

// ReclaimHostPage removes only unlinked events. It revalidates the policy in
// the write transaction alongside alert links and the rule history window.
func (db *DB) ReclaimHostPage(ctx context.Context, id string, revision int64, filter HostReclaimFilter, now time.Time) (HostReclaimPage, error) {
	if !db.nativeRetentionRun(id) || !validTime(filter.Before) || !validTime(filter.KeepRuleInputsSince) || !validTime(now) {
		return HostReclaimPage{}, ErrInvalid
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return HostReclaimPage{}, dbError(ctx, err)
	}
	defer tx.Rollback()
	policy, err := db.hostRetention(ctx, tx, id)
	if err != nil {
		return HostReclaimPage{}, err
	}
	if !policy.Enabled || policy.Revision != revision || filter.OldMacDiagnostics && !policy.GroupMacRepeats {
		return HostReclaimPage{}, ErrConflict
	}
	keys, last, err := reclaimableEvents(ctx, tx, id, filter, HostReclaimPageSize)
	if err != nil || len(keys) == 0 {
		return HostReclaimPage{}, err
	}
	if err := removePrunedRows(ctx, tx, id, keys, "event_id", "omamori_event_fields", "omamori_host_candidates", "omamori_events"); err != nil {
		return HostReclaimPage{}, err
	}
	if err := updateAfterPrune(ctx, tx, id, len(keys), 0, now, filter.OldMacDiagnostics); err != nil {
		return HostReclaimPage{}, err
	}
	if err := tx.Commit(); err != nil {
		return HostReclaimPage{}, dbError(ctx, err)
	}
	return HostReclaimPage{Removed: len(keys), Last: last}, nil
}

func (db *DB) PreviewHostReclaim(ctx context.Context, id string, filter HostReclaimFilter) (int, error) {
	if !db.nativeRetentionRun(id) || !validTime(filter.Before) || !validTime(filter.KeepRuleInputsSince) {
		return 0, ErrInvalid
	}
	tx, err := db.sql.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, dbError(ctx, err)
	}
	defer tx.Rollback()
	keys, _, err := reclaimableEvents(ctx, tx, id, filter, HostReclaimPageSize)
	return len(keys), err
}

func reclaimableEvents(ctx context.Context, tx *sql.Tx, id string, filter HostReclaimFilter, limit int) ([]string, HostReclaimPosition, error) {
	query := `SELECT e.event_id,e.event_time FROM omamori_events e INDEXED BY omamori_events_time WHERE e.run_id=? AND e.event_time<?
		AND NOT EXISTS (SELECT 1 FROM omamori_alert_events a WHERE a.run_id=e.run_id AND a.event_id=e.event_id)
		AND (e.event_time<? OR NOT EXISTS (SELECT 1 FROM omamori_host_candidates c WHERE c.run_id=e.run_id AND c.event_id=e.event_id))`
	args := []any{id, filter.Before.UnixNano(), filter.KeepRuleInputsSince.UnixNano()}
	if filter.After.EventID != "" {
		// Match the chronological index, including its tie-breaking columns.
		query += " AND (e.event_time,e.run_id,e.event_id)>(?,?,?)"
		args = append(args, filter.After.Time, id, filter.After.EventID)
	}
	if filter.OldMacDiagnostics {
		query += ` AND e.source='macos'
			AND EXISTS (SELECT 1 FROM omamori_event_fields f WHERE f.run_id=e.run_id AND f.event_id=e.event_id AND f.field_name='message' AND f.field_value IN (?,?))
			AND json_extract(e.document,'$.fields.product')='macos'
			AND json_extract(e.document,'$.fields.collector')='unified-log'
			AND json_extract(e.document,'$.fields.process')='syspolicyd'
			AND json_extract(e.document,'$.fields.log_level')='Error'
			AND COALESCE(json_extract(e.document,'$.fields.action'),'')=''
			AND NOT EXISTS (SELECT 1 FROM omamori_host_repeats r WHERE r.run_id=e.run_id AND r.event_id=e.event_id)`
		args = append(args, quarantineDiagnostic, migDiagnostic)
	}
	query += " ORDER BY e.event_time,e.event_id LIMIT ?"
	rows, err := tx.QueryContext(ctx, query, append(args, limit)...)
	if err != nil {
		return nil, HostReclaimPosition{}, dbError(ctx, err)
	}
	defer rows.Close()
	var keys []string
	var last HostReclaimPosition
	for rows.Next() {
		if err := rows.Scan(&last.EventID, &last.Time); err != nil {
			return nil, HostReclaimPosition{}, dbError(ctx, err)
		}
		keys = append(keys, last.EventID)
	}
	if err := rows.Err(); err != nil {
		return nil, HostReclaimPosition{}, dbError(ctx, err)
	}
	return keys, last, nil
}

// TrimSQLiteWAL uses a short wait to avoid stalling native collection on an
// analyst's open snapshot. False means committed pages remain in the WAL.
func (db *DB) TrimSQLiteWAL(ctx context.Context) (bool, error) {
	if db.driver != "sqlite" {
		return false, ErrInvalid
	}
	conn, err := db.sql.Conn(ctx)
	if err != nil {
		return false, dbError(ctx, err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout=150"); err != nil {
		return false, dbError(ctx, err)
	}
	defer conn.ExecContext(context.WithoutCancel(ctx), "PRAGMA busy_timeout=5000")
	var busy, log, copied int
	if err := conn.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &log, &copied); err != nil {
		return false, dbError(ctx, err)
	}
	return busy == 0, nil
}
