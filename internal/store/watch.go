package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
)

// WatchCursor is advanced in the same transaction as its normalized sensor evidence.
type WatchCursor struct {
	Version                                              int64
	File                                                 string
	Generation, Offset, Line                             int64
	Anchor                                               string
	Discarding                                           bool
	Events, Alerts, Skipped, Duplicates, Rotations, Gaps int64
}

var watchKey = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (db *DB) WatchPosition(ctx context.Context, key string) (WatchCursor, error) {
	var c WatchCursor
	var data string
	var version int64
	if !watchKey.MatchString(key) {
		return c, ErrInvalid
	}
	err := db.sql.QueryRowContext(ctx, db.bind("SELECT version, document FROM omamori_watch_cursors WHERE source_id=?"), key).Scan(&version, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return c, nil
	}
	if err != nil {
		return c, dbError(ctx, err)
	}
	if json.Unmarshal([]byte(data), &c) != nil || c.Version != version || c.Offset < 0 || c.Line < 0 || version < 1 {
		return WatchCursor{}, ErrInvalid
	}
	return c, nil
}

// CommitWatch requires the prior version. Event IDs identify positions in a file generation;
// equal records at separate positions are distinct evidence. Each sensor alert links one event.
func (db *DB) CommitWatch(ctx context.Context, key string, c WatchCursor, input RunInput) (WatchCursor, error) {
	if !watchKey.MatchString(key) || c.Offset < 0 || c.Line < 0 || c.Version < 0 {
		return WatchCursor{}, ErrInvalid
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return WatchCursor{}, dbError(ctx, err)
	}
	defer tx.Rollback()
	prior := c.Version
	c.Version++
	if prior == 0 {
		if _, err := tx.ExecContext(ctx, db.bind("INSERT INTO omamori_watch_cursors(source_id,version,document) VALUES(?,?,?)"), key, c.Version, "{}"); err != nil {
			tx.Rollback()
			if current, e := db.WatchPosition(ctx, key); e == nil && current.Version > 0 {
				return WatchCursor{}, ErrConflict
			}
			return WatchCursor{}, dbError(ctx, err)
		}
	} else {
		result, err := tx.ExecContext(ctx, db.bind("UPDATE omamori_watch_cursors SET version=? WHERE source_id=? AND version=?"), c.Version, key, prior)
		if err != nil {
			return WatchCursor{}, dbError(ctx, err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return WatchCursor{}, ErrConflict
		}
	}
	newEvents := make(map[string]bool, len(input.Events))
	events := make([]Event, 0, len(input.Events))
	for _, event := range input.Events {
		if !watchKey.MatchString(event.ID) {
			return WatchCursor{}, ErrInvalid
		}
		var exists int
		err := tx.QueryRowContext(ctx, db.bind("SELECT 1 FROM omamori_watch_seen WHERE source_id=? AND record_hash=?"), key, event.ID).Scan(&exists)
		if err == nil {
			c.Duplicates++
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return WatchCursor{}, dbError(ctx, err)
		}
		if _, err := tx.ExecContext(ctx, db.bind("INSERT INTO omamori_watch_seen(source_id,record_hash) VALUES(?,?)"), key, event.ID); err != nil {
			return WatchCursor{}, dbError(ctx, err)
		}
		newEvents[event.ID] = true
		events = append(events, event)
	}
	alerts := make([]Alert, 0, len(input.Alerts))
	for _, alert := range input.Alerts {
		if len(alert.EventIDs) != 1 {
			return WatchCursor{}, ErrInvalid
		}
		if newEvents[alert.EventIDs[0]] {
			alerts = append(alerts, alert)
		}
	}
	if len(events) > 0 {
		input.Events, input.Alerts = events, alerts
		clean, digest, err := normalizeRun(input)
		if err != nil {
			return WatchCursor{}, err
		}
		if _, err := db.insertRun(ctx, tx, clean, digest); err != nil {
			return WatchCursor{}, err
		}
		if err := db.enqueueSensorWorkflow(ctx, tx, clean); err != nil {
			return WatchCursor{}, err
		}
	}
	c.Events += int64(len(events))
	c.Alerts += int64(len(alerts))
	data, err := json.Marshal(c)
	if err != nil {
		return WatchCursor{}, ErrInvalid
	}
	if _, err := tx.ExecContext(ctx, db.bind("UPDATE omamori_watch_cursors SET document=? WHERE source_id=?"), string(data), key); err != nil {
		return WatchCursor{}, dbError(ctx, err)
	}
	if err := tx.Commit(); err != nil {
		return WatchCursor{}, dbError(ctx, err)
	}
	return c, nil
}
