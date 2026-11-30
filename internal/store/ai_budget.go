package store

import (
	"context"
	"errors"
	"time"
)

var ErrTokenBudget = errors.New("daily background AI token allowance reached")

// A reservation belongs to its UTC dispatch day, including after a restart or
// midnight rollover. Native and investigation reviews share this one ledger.
type AIReservation struct {
	ID            string
	Day           string
	Input, Output int
}
type AIDayUsage struct {
	Day                                              string
	Input, Output, Unknown, Pending, Calls, Measured int64
}

func (s AIDayUsage) Charged() int64 { return s.Input + s.Output + s.Unknown + s.Pending }

const aiSpendDDL = "CREATE TABLE IF NOT EXISTS omamori_ai_spend (id VARCHAR(80) PRIMARY KEY, day_key VARCHAR(10) NOT NULL, run_id VARCHAR(80) NOT NULL, lane VARCHAR(16) NOT NULL, started_ns BIGINT NOT NULL, input_reserve BIGINT NOT NULL, output_reserve BIGINT NOT NULL, wire_bytes BIGINT NOT NULL, input_actual BIGINT NOT NULL, output_actual BIGINT NOT NULL, status VARCHAR(12) NOT NULL)"

func (db *DB) dayUsage(ctx context.Context, q executor, day string) (AIDayUsage, error) {
	out := AIDayUsage{Day: day}
	err := q.QueryRowContext(ctx, db.bind(`SELECT COALESCE(SUM(input_actual),0),COALESCE(SUM(output_actual),0),
	COALESCE(SUM(CASE WHEN status='unknown' THEN input_reserve+output_reserve ELSE 0 END),0),
	COALESCE(SUM(CASE WHEN status='reserved' THEN input_reserve+output_reserve ELSE 0 END),0),
	COUNT(*),COALESCE(SUM(CASE WHEN status='measured' THEN 1 ELSE 0 END),0)
	FROM omamori_ai_spend WHERE day_key=?`), day).Scan(&out.Input, &out.Output, &out.Unknown, &out.Pending, &out.Calls, &out.Measured)
	if err != nil {
		return out, dbError(ctx, err)
	}
	return out, nil
}
func (db *DB) AIDailyUsage(ctx context.Context, now time.Time) (AIDayUsage, error) {
	return db.dayUsage(ctx, db.sql, now.UTC().Format(time.DateOnly))
}

// ReserveAICall charges headroom and persists the hourly attempt before the
// call can leave the service. SQLite writers serialize the check and the insert.
func (db *DB) ReserveAICall(ctx context.Context, host, lane string, st AIState, limit, wireBytes, input, output int) (AIReservation, error) {
	var res AIReservation
	if db.driver != "sqlite" || !identifier.MatchString(host) || (lane != "native" && lane != "workflow") || !validTime(st.LastAttempt) || limit <= 0 || input < 1 || output < 1 || input > 1<<25 || output > 16000 || wireBytes < 1 {
		return res, ErrInvalid
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return res, dbError(ctx, err)
	}
	defer tx.Rollback()
	res.Day = st.LastAttempt.UTC().Format(time.DateOnly)
	res.Input, res.Output = input, output
	usage, err := db.dayUsage(ctx, tx, res.Day)
	if err != nil {
		return res, err
	}
	if usage.Charged()+int64(input)+int64(output) > int64(limit) {
		return res, ErrTokenBudget
	}
	res.ID, err = randomID("spend_")
	if err != nil {
		return res, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO omamori_ai_spend(id,day_key,run_id,lane,started_ns,input_reserve,output_reserve,wire_bytes,input_actual,output_actual,status) VALUES(?,?,?,?,?,?,?,?,0,0,'reserved')`, res.ID, res.Day, host, lane, st.LastAttempt.UnixNano(), input, output, wireBytes)
	if err != nil {
		return res, dbError(ctx, err)
	}
	if err = db.writeAIState(ctx, tx, host, st.Cursor, st); err != nil {
		return res, err
	}
	if err = tx.Commit(); err != nil {
		return res, dbError(ctx, err)
	}
	return res, nil
}

func (db *DB) SettleAICall(ctx context.Context, id string, input, output int, known bool) error {
	if input < 0 || output < 0 || !identifier.MatchString(id) {
		return ErrInvalid
	}
	status := "measured"
	if !known {
		input, output, status = 0, 0, "unknown"
	}
	r, err := db.sql.ExecContext(ctx, db.bind("UPDATE omamori_ai_spend SET input_actual=?, output_actual=?, status=? WHERE id=? AND status='reserved'"), input, output, status, id)
	if err != nil {
		return dbError(ctx, err)
	}
	n, err := r.RowsAffected()
	if err != nil {
		return dbError(ctx, err)
	}
	if n == 1 {
		return nil
	}
	var a, b int
	var was string
	if err := db.sql.QueryRowContext(ctx, db.bind("SELECT input_actual,output_actual,status FROM omamori_ai_spend WHERE id=?"), id).Scan(&a, &b, &was); err != nil {
		return dbError(ctx, err)
	}
	if a == input && b == output && was == status {
		return nil
	}
	return ErrConflict
}

// Only the process holding the collector lock invokes recovery. A previous
// process could have dispatched a request even if it never received a reply.
func (db *DB) RecoverAISpend(ctx context.Context, host string) error {
	_, err := db.sql.ExecContext(ctx, db.bind("UPDATE omamori_ai_spend SET status='unknown' WHERE run_id=? AND status='reserved'"), host)
	if err != nil {
		return dbError(ctx, err)
	}
	return nil
}

// An old read-only UI can still open v4 native inboxes. Token accounting
// starts when a v5 worker handles new requests, never by inventing old totals.
func (db *DB) AIBudgetReady(ctx context.Context) (bool, error) {
	var v int
	if err := db.sql.QueryRowContext(ctx, "SELECT MAX(version) FROM omamori_schema").Scan(&v); err != nil {
		return false, dbError(ctx, err)
	}
	return v >= 5, nil
}
