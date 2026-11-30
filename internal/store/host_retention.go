package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

var hostRetentionSchema = []string{
	`CREATE TABLE IF NOT EXISTS omamori_host_retention (
		run_id VARCHAR(80) PRIMARY KEY REFERENCES omamori_host_state(run_id),
		revision BIGINT NOT NULL, enabled INTEGER NOT NULL, raw_age_ns BIGINT NOT NULL, group_mac INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS omamori_host_repeats (
		run_id VARCHAR(80) NOT NULL, bucket_ns BIGINT NOT NULL, fingerprint VARCHAR(64) NOT NULL,
		event_id VARCHAR(80) NOT NULL, first_ns BIGINT NOT NULL, last_ns BIGINT NOT NULL, occurrences BIGINT NOT NULL,
		PRIMARY KEY(run_id,bucket_ns,fingerprint),
		FOREIGN KEY(run_id,event_id) REFERENCES omamori_events(run_id,event_id) ON DELETE CASCADE
	)`,
	`CREATE INDEX IF NOT EXISTS omamori_host_repeats_sample ON omamori_host_repeats(run_id,event_id)`,
}

type HostRetentionPolicy struct {
	Revision                 int64
	Enabled, GroupMacRepeats bool
	RawAge                   time.Duration
}

const (
	DefaultHostRawAge = 24 * time.Hour
	MinHostRawAge     = time.Hour
	MaxHostRawAge     = 365 * 24 * time.Hour
)

func DefaultHostRetention() HostRetentionPolicy {
	return HostRetentionPolicy{RawAge: DefaultHostRawAge, GroupMacRepeats: true}
}

func (p HostRetentionPolicy) Valid() bool {
	return p.Revision >= 0 && p.RawAge >= MinHostRawAge && p.RawAge <= MaxHostRawAge
}

func (db *DB) HostRetentionReady(ctx context.Context) (bool, error) {
	if db.driver != "sqlite" {
		return false, ErrInvalid
	}
	var version int
	err := db.sql.QueryRowContext(ctx, "SELECT MAX(version) FROM omamori_schema").Scan(&version)
	if err != nil {
		return false, dbError(ctx, err)
	}
	return version >= 6, nil
}

func (db *DB) HostRetention(ctx context.Context, runID string) (HostRetentionPolicy, error) {
	if !db.nativeRetentionRun(runID) {
		return HostRetentionPolicy{}, ErrInvalid
	}
	return db.hostRetention(ctx, db.sql, runID)
}

func (db *DB) nativeRetentionRun(id string) bool {
	return db.driver == "sqlite" && strings.HasPrefix(id, "host_") && identifier.MatchString(id)
}

func (db *DB) hostRetention(ctx context.Context, q executor, runID string) (HostRetentionPolicy, error) {
	var policy HostRetentionPolicy
	err := q.QueryRowContext(ctx, "SELECT revision,enabled,raw_age_ns,group_mac FROM omamori_host_retention WHERE run_id=?", runID).Scan(&policy.Revision, &policy.Enabled, &policy.RawAge, &policy.GroupMacRepeats)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultHostRetention(), nil
	}
	if err != nil {
		return policy, dbError(ctx, err)
	}
	if !policy.Valid() {
		return policy, ErrDatabase
	}
	return policy, nil
}

// SetHostRetention uses the revision read at preview, so a stale TUI cannot
// overwrite a newer decision. Writes are scoped to one existing native stream.
func (db *DB) SetHostRetention(ctx context.Context, id string, policy HostRetentionPolicy) (HostRetentionPolicy, error) {
	if !db.nativeRetentionRun(id) || !policy.Valid() {
		return HostRetentionPolicy{}, ErrInvalid
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return HostRetentionPolicy{}, dbError(ctx, err)
	}
	defer tx.Rollback()
	var mode string
	if err := tx.QueryRowContext(ctx, "SELECT mode FROM omamori_runs WHERE id=?", id).Scan(&mode); err != nil {
		return HostRetentionPolicy{}, dbError(ctx, err)
	}
	if mode != HostMode {
		return HostRetentionPolicy{}, ErrInvalid
	}
	current, err := db.hostRetention(ctx, tx, id)
	if err != nil {
		return HostRetentionPolicy{}, err
	}
	if current.Revision != policy.Revision {
		return HostRetentionPolicy{}, ErrConflict
	}
	policy.Revision++
	_, err = tx.ExecContext(ctx, `INSERT INTO omamori_host_retention(run_id,revision,enabled,raw_age_ns,group_mac) VALUES(?,?,?,?,?)
		ON CONFLICT(run_id) DO UPDATE SET revision=excluded.revision,enabled=excluded.enabled,raw_age_ns=excluded.raw_age_ns,group_mac=excluded.group_mac`,
		id, policy.Revision, policy.Enabled, policy.RawAge, policy.GroupMacRepeats)
	if err != nil {
		return HostRetentionPolicy{}, dbError(ctx, err)
	}
	if err := tx.Commit(); err != nil {
		return HostRetentionPolicy{}, dbError(ctx, err)
	}
	return policy, nil
}
