package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"
)

const HostMode = "native-siem"

// HostState is committed atomically with the events and rule alerts it describes.
// Each source on a host appends to one live run, so a case can link evidence
// across polls and restarts without duplicating earlier events.
type HostState struct {
	RuleCount                                                          int
	RuleRevision                                                       string
	RunID, Host, Source, Cursor, State, Detail                         string
	Version, Events, Alerts, Skipped, Duplicates, Gaps, LimitedWindows int64
	Started, Updated, LastEvent                                        time.Time
	Retention                                                          HostRetentionState
}

type HostRetentionState struct {
	Revision, ReclaimedEvents, ReclaimedDiagnostics, GroupedRepeats int64
	LastReclaimed                                                   time.Time
}

func HostRunID(host, source string) string { return "host_" + hash(host+"\x00"+source) }

func (db *DB) HostState(ctx context.Context, runID string) (HostState, error) {
	var state HostState
	var data string
	var version int64
	err := db.sql.QueryRowContext(ctx, db.bind("SELECT version,document FROM omamori_host_state WHERE run_id=?"), runID).Scan(&version, &data)
	if err != nil {
		return state, dbError(ctx, err)
	}
	if json.Unmarshal([]byte(data), &state) != nil || state.RunID != runID || state.Version != version {
		return HostState{}, ErrDatabase
	}
	return state, nil
}

type HostRecord struct {
	Event     Event
	Candidate bool
}

// HostHistory selects only records consumed by at least one base rule. Routine
// journal traffic remains searchable without displacing SSH correlation history.
func (db *DB) HostHistory(ctx context.Context, runID string, from, to time.Time, limit int) ([]Event, error) {
	if !identifier.MatchString(runID) || limit < 1 || limit > 10000 {
		return nil, ErrInvalid
	}
	rows, err := db.sql.QueryContext(ctx, db.bind(`SELECT e.document FROM omamori_host_candidates c JOIN omamori_events e ON e.run_id=c.run_id AND e.event_id=c.event_id WHERE c.run_id=? AND c.moment>=? AND c.moment<=? ORDER BY c.moment DESC,c.ordinal DESC LIMIT ?`), runID, from.UnixNano(), to.UnixNano(), limit)
	if err != nil {
		return nil, dbError(ctx, err)
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var doc string
		var e Event
		if err := rows.Scan(&doc); err != nil || json.Unmarshal([]byte(doc), &e) != nil {
			return nil, ErrDatabase
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, dbError(ctx, err)
	}
	return out, nil
}

func (db *DB) CommitHost(ctx context.Context, s HostState, records []HostRecord, alerts []Alert) (HostState, error) {
	if !strings.HasPrefix(s.RunID, "host_") || !identifier.MatchString(s.RunID) || s.Version < 0 || !validTime(s.Updated) || len(s.Cursor) > 1<<20 || len(records) > 10000 || len(alerts) > 20000 {
		return HostState{}, ErrInvalid
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return HostState{}, dbError(ctx, err)
	}
	defer tx.Rollback()
	label := "Host SIEM · " + cleanText(s.Host)
	if s.Version == 0 {
		s.Started = s.Updated
		if _, err := db.insertRun(ctx, tx, RunInput{ID: s.RunID, Made: s.Started, Mode: HostMode, Label: label}, ""); err != nil {
			return HostState{}, err
		}
		_, err = tx.ExecContext(ctx, db.bind("INSERT INTO omamori_host_state(run_id,version,document) VALUES(?,?,?)"), s.RunID, 0, "{}")
		if err != nil {
			return HostState{}, dbError(ctx, err)
		}
	}
	changed, err := tx.ExecContext(ctx, db.bind("UPDATE omamori_host_state SET version=version+1 WHERE run_id=? AND version=?"), s.RunID, s.Version)
	if err != nil {
		return HostState{}, dbError(ctx, err)
	}
	if n, err := changed.RowsAffected(); err != nil || n != 1 {
		return HostState{}, ErrConflict
	}
	s.Version++
	groupMac := false
	if db.driver == "sqlite" {
		policy, err := db.hostRetention(ctx, tx, s.RunID)
		if err != nil {
			return HostState{}, err
		}
		s.Retention.Revision = policy.Revision
		groupMac = policy.Enabled && policy.GroupMacRepeats && s.Source == "macos"
	}
	// Keep individual source rows for every alert link, even when the caller
	// supplied a record that was not marked as a rule candidate.
	linked := map[string]bool{}
	for _, a := range alerts {
		for _, id := range a.EventIDs {
			linked[id] = true
		}
	}
	repeats := map[repeatKey]HostRepeatGroup{}
	var events []Event
	var candidates []int
	inBatch := make(map[string]bool, len(records))
	for _, rec := range records {
		ev, err := normalizeEvent(rec.Event)
		if err != nil {
			return HostState{}, err
		}
		exists, err := db.hostRecordExists(ctx, tx, s.RunID, ev.ID, false)
		if err != nil {
			return HostState{}, err
		}
		if exists || inBatch[ev.ID] {
			s.Duplicates++
			continue
		}
		inBatch[ev.ID] = true
		if ev.Time.After(s.LastEvent) {
			s.LastEvent = ev.Time
		}
		if groupMac && !rec.Candidate && !linked[ev.ID] && macRepeat(ev) {
			grouped, err := db.recordRepeat(ctx, tx, s.RunID, repeats, ev)
			if err != nil {
				return HostState{}, err
			}
			if grouped {
				s.Retention.GroupedRepeats++
				continue
			}
		}
		events = append(events, ev)
		if rec.Candidate {
			candidates = append(candidates, len(events)-1)
		}
	}
	var fresh []Alert
	clear(inBatch)
	for _, a := range alerts {
		clean, err := normalizeAlert(a, nil)
		if err != nil {
			return HostState{}, err
		}
		exists, err := db.hostRecordExists(ctx, tx, s.RunID, a.ID, true)
		if err != nil {
			return HostState{}, err
		}
		if exists || inBatch[a.ID] {
			continue
		}
		inBatch[a.ID] = true
		fresh = append(fresh, clean)
	}
	if err := db.insertRecords(ctx, tx, s.RunID, events, fresh); err != nil {
		return HostState{}, err
	}
	if err := db.saveRepeats(ctx, tx, s.RunID, repeats); err != nil {
		return HostState{}, err
	}
	if err := db.queueNativeAI(ctx, tx, s, events, fresh); err != nil {
		return HostState{}, err
	}
	for _, i := range candidates {
		e := events[i]
		if _, err := tx.ExecContext(ctx, db.bind("INSERT INTO omamori_host_candidates(run_id,event_id,moment,ordinal) VALUES(?,?,?,?)"), s.RunID, e.ID, e.Time.UnixNano(), s.Events+int64(i)+1); err != nil {
			return HostState{}, dbError(ctx, err)
		}
	}
	s.Events += int64(len(events))
	s.Alerts += int64(len(fresh))
	s.Detail = cleanText(s.Detail)
	data, err := json.Marshal(s)
	if err != nil {
		return HostState{}, ErrInvalid
	}
	if _, err := tx.ExecContext(ctx, db.bind("UPDATE omamori_host_state SET document=? WHERE run_id=?"), string(data), s.RunID); err != nil {
		return HostState{}, dbError(ctx, err)
	}
	if _, err := tx.ExecContext(ctx, db.bind("UPDATE omamori_runs SET event_count=event_count+?,alert_count=alert_count+? WHERE id=?"), len(events), len(fresh), s.RunID); err != nil {
		return HostState{}, dbError(ctx, err)
	}
	if err := tx.Commit(); err != nil {
		return HostState{}, dbError(ctx, err)
	}
	return s, nil
}

func (db *DB) hostRecordExists(ctx context.Context, tx *sql.Tx, runID, id string, alert bool) (bool, error) {
	table, key := "omamori_events", "event_id"
	if alert {
		table, key = "omamori_alerts", "alert_id"
	}
	var n int
	err := tx.QueryRowContext(ctx, db.bind(fmt.Sprintf("SELECT 1 FROM %s WHERE run_id=? AND %s=?", table, key)), runID, id).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, dbError(ctx, err)
	}
	return true, nil
}

// HostThresholdReported checks whether the same rule revision and group already
// fired within a reconstructed burst. Late records can move the crossing onto
// another initial event. The original evidence and any case links stay immutable.
func (db *DB) HostThresholdReported(ctx context.Context, runID, rule, revision string, group map[string]string, first, last time.Time) (bool, error) {
	rows, err := db.sql.QueryContext(ctx, db.bind("SELECT document FROM omamori_alerts WHERE run_id=? AND rule_name=? AND alert_time>=? AND alert_time<=?"), runID, rule, first.UnixNano(), last.UnixNano())
	if err != nil {
		return false, dbError(ctx, err)
	}
	defer rows.Close()
	for rows.Next() {
		var doc string
		var a struct {
			Group   map[string]string
			Payload struct {
				Revision string `json:"rule_sha256"`
			}
		}
		if rows.Scan(&doc) != nil || json.Unmarshal([]byte(doc), &a) != nil {
			return false, ErrDatabase
		}
		if maps.Equal(a.Group, group) && a.Payload.Revision == revision {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, dbError(ctx, err)
	}
	return false, nil
}

// ExistingHostEvents includes observations that did not qualify for a rule when
// collected. Re-reading them after profile activation must not create new alerts.
func (db *DB) ExistingHostEvents(ctx context.Context, runID string, ids []string) (map[string]bool, error) {
	if !identifier.MatchString(runID) || len(ids) > 10000 {
		return nil, ErrInvalid
	}
	known := make(map[string]bool)
	for len(ids) > 0 {
		n := min(256, len(ids))
		keys := ids[:n]
		ids = ids[n:]
		args := []any{runID}
		for _, k := range keys {
			args = append(args, k)
		}
		marks := strings.TrimSuffix(strings.Repeat("?,", n), ",")
		rows, err := db.sql.QueryContext(ctx, db.bind("SELECT event_id FROM omamori_events WHERE run_id=? AND event_id IN ("+marks+")"), args...)
		if err != nil {
			return nil, dbError(ctx, err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, dbError(ctx, err)
			}
			known[id] = true
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, dbError(ctx, err)
		}
	}
	return known, nil
}
