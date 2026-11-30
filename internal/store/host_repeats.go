package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/kenzietann/omamori/internal/event"
)

const (
	HostRepeatWindow     = 5 * time.Minute
	OldDiagnosticAge     = time.Hour
	quarantineDiagnostic = "Unable to initialize qtn_proc: 3"
	migDiagnostic        = "dispatch_mig_server returned 268435459"
)

func macRepeat(e Event) bool {
	f := e.Fields
	return e.Source == "macos" && f[event.Product] == "macos" && f[event.Collector] == "unified-log" &&
		f[event.Process] == "syspolicyd" && f["log_level"] == "Error" && f[event.Action] == "" &&
		(f[event.Message] == quarantineDiagnostic || f[event.Message] == migDiagnostic)
}

type repeatKey struct {
	Bucket      int64
	Fingerprint string
}

type HostRepeatGroup struct {
	EventID, Message string
	First, Last      time.Time
	Occurrences      int64
}

func (db *DB) recordRepeat(ctx context.Context, tx *sql.Tx, runID string, groups map[repeatKey]HostRepeatGroup, e Event) (bool, error) {
	fields, err := json.Marshal(e.Fields)
	if err != nil {
		return false, ErrInvalid
	}
	key := repeatKey{e.Time.Truncate(HostRepeatWindow).UnixNano(), hash(string(fields))}
	group, seen := groups[key]
	if !seen {
		if err := tx.QueryRowContext(ctx, "SELECT event_id FROM omamori_host_repeats WHERE run_id=? AND bucket_ns=? AND fingerprint=?", runID, key.Bucket, key.Fingerprint).Scan(&group.EventID); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, dbError(ctx, err)
		}
		group.First, group.Last = e.Time, e.Time
	}
	repeated := group.EventID != ""
	if !repeated {
		group.EventID = e.ID
	}
	if e.Time.Before(group.First) {
		group.First = e.Time
	}
	if e.Time.After(group.Last) {
		group.Last = e.Time
	}
	group.Occurrences++
	groups[key] = group
	return repeated, nil
}

func (db *DB) saveRepeats(ctx context.Context, tx *sql.Tx, runID string, groups map[repeatKey]HostRepeatGroup) error {
	for k, g := range groups {
		_, err := tx.ExecContext(ctx, `INSERT INTO omamori_host_repeats(run_id,bucket_ns,fingerprint,event_id,first_ns,last_ns,occurrences) VALUES(?,?,?,?,?,?,?)
			ON CONFLICT(run_id,bucket_ns,fingerprint) DO UPDATE SET first_ns=MIN(first_ns,excluded.first_ns),
			last_ns=MAX(last_ns,excluded.last_ns),occurrences=occurrences+excluded.occurrences`,
			runID, k.Bucket, k.Fingerprint, g.EventID, g.First.UnixNano(), g.Last.UnixNano(), g.Occurrences)
		if err != nil {
			return dbError(ctx, err)
		}
	}
	return nil
}

func (db *DB) RecentHostRepeats(ctx context.Context, id string) ([]HostRepeatGroup, error) {
	if !db.nativeRetentionRun(id) {
		return nil, ErrInvalid
	}
	rows, err := db.sql.QueryContext(ctx, `SELECT r.event_id,json_extract(e.document,'$.fields.message'),r.first_ns,r.last_ns,r.occurrences
		FROM omamori_host_repeats r JOIN omamori_events e ON r.run_id=e.run_id AND r.event_id=e.event_id
		WHERE r.run_id=? AND r.occurrences>1 ORDER BY r.bucket_ns DESC,r.fingerprint LIMIT 8`, id)
	if err != nil {
		return nil, dbError(ctx, err)
	}
	defer rows.Close()
	var groups []HostRepeatGroup
	for rows.Next() {
		var g HostRepeatGroup
		var first, last int64
		if err := rows.Scan(&g.EventID, &g.Message, &first, &last, &g.Occurrences); err != nil {
			return nil, dbError(ctx, err)
		}
		g.First, g.Last = time.Unix(0, first).UTC(), time.Unix(0, last).UTC()
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, dbError(ctx, err)
	}
	return groups, nil
}
