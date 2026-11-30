package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/nativereview"
)

// Workflow work references original immutable evidence. The local store owns
// one bounded pending queue; checked annotations get a distinct derived run.
func workflowSchemas(create func(string) string) []string {
	return []string{
		create(`CREATE TABLE IF NOT EXISTS omamori_workflow_sources (seq INTEGER PRIMARY KEY AUTOINCREMENT,run_id VARCHAR(80) NOT NULL UNIQUE,stored_ns BIGINT NOT NULL,FOREIGN KEY(run_id) REFERENCES omamori_runs(id) ON DELETE CASCADE)`),
		create(`CREATE TABLE IF NOT EXISTS omamori_workflow_queue (seq INTEGER PRIMARY KEY AUTOINCREMENT, job_id VARCHAR(80) NOT NULL UNIQUE, scope VARCHAR(20) NOT NULL, kind VARCHAR(32) NOT NULL, run_id VARCHAR(80) NOT NULL, event_id VARCHAR(80) NOT NULL, alert_id VARCHAR(80) NOT NULL, signal $TEXT NOT NULL, priority INTEGER NOT NULL, fingerprint VARCHAR(64) NOT NULL, queued_ns BIGINT NOT NULL, updated_ns BIGINT NOT NULL, state VARCHAR(24) NOT NULL, FOREIGN KEY(run_id,event_id) REFERENCES omamori_events(run_id,event_id) ON DELETE CASCADE)`),
		"CREATE INDEX IF NOT EXISTS omamori_workflow_pending ON omamori_workflow_queue(state,scope,priority,seq)",
		"CREATE INDEX IF NOT EXISTS omamori_workflow_equivalent ON omamori_workflow_queue(fingerprint,state,updated_ns)",
	}
}

const WorkflowMode = "workflow-triage"

func WorkflowRunID(hostID string) string { return "workflow_" + hash(hostID) }

const workflowQueueLimit = 2048
const workflowImportLimit = 128

type WorkflowJob struct {
	Seq                                                           int64
	ID, Scope, Kind, RunID, EventID, AlertID, Signal, Fingerprint string
	Priority                                                      int
	Event                                                         Event
}
type WorkflowCounts struct{ Pending, Reviewed, Grouped, Skipped int64 }
type WorkflowReceipt struct {
	Eligible, Added         int
	Capped, AlreadyAnalyzed bool
}

func workflowClass(kind string) string {
	if kind == "suricata" || kind == "wazuh" {
		return "sensors"
	}
	return "investigations"
}
func workflowPriority(kind string, e Event, a Alert) int {
	severity := map[string]int{"medium": 2, "high": 3, "critical": 4}[strings.ToLower(a.Level)]
	f := e.Fields
	switch kind {
	case "suricata", "wazuh":
		return severity
	case "trivy":
		if f["vulnerability_id"] != "" && f["package"] != "" {
			if f["cisa_kev"] == "listed" {
				return max(3, severity)
			}
			if severity >= 3 {
				return severity
			}
		}
	case "detect", "forensics":
		if severity >= 3 {
			return severity
		}
	case "clamav", "sandbox":
		if f["signature"] != "" && a.ID != "" && (kind != "clamav" || strings.EqualFold(f["result"], "FOUND")) {
			return max(2, severity)
		}
	case "patch-review":
		if slices.Contains([]string{"newly_reported", "still_reported", "needs_review", "open"}, f["state"]) && f["vulnerability_id"] != "" && f["package"] != "" {
			return max(2, severity)
		}
	case "misp", "stix":
		if f["status_at_review"] == "active" && f["observable_value"] != "" {
			return max(2, severity)
		}
	}
	return 0
}

// projectWorkflow omits raw records, credentials, HTTP bodies, binary samples,
// arbitrary exporter text, absolute source paths and case notes. Each kind owns
// a smaller explicit list; the checker sees only facts present in this record.
func projectWorkflow(j WorkflowJob) Event {
	original := j.Event
	f := map[string]string{"workflow_type": j.Kind, "evidence_source": original.Source}
	if j.Priority >= 4 {
		f["triage_priority"] = "critical"
	} else if j.Priority == 3 {
		f["triage_priority"] = "high"
	} else {
		f["triage_priority"] = "medium"
	}
	if j.Signal != "" {
		f["signal"] = j.Signal
	}
	for _, k := range nativereview.WorkflowFields(j.Kind) {
		if k == "signal" || k == "workflow_type" || k == "evidence_source" || k == "triage_priority" {
			continue
		}
		if v := original.Fields[k]; v != "" {
			f[k] = v
		}
	}
	return Event{RunID: j.RunID, ID: j.EventID, Time: original.Time, Source: j.Kind, Ref: original.Ref, Fields: f}
}
func (j WorkflowJob) ReviewEvent() Event { return projectWorkflow(j) }

func (db *DB) enqueueWorkflow(ctx context.Context, tx *sql.Tx, kind string, e Event, a Alert, runID string, observed time.Time) (bool, bool, error) {
	priority := workflowPriority(kind, e, a)
	if priority == 0 {
		return false, false, nil
	}
	scope := workflowClass(kind)
	j := WorkflowJob{Kind: kind, Priority: priority, Scope: scope, Signal: a.Rule, Event: e}
	facts := projectWorkflow(j).Fields
	// Only exact projected facts for the same sensor identity qualify for
	// coalescing. Other source runs remain independent investigations.
	body, _ := json.Marshal([]any{kind, a.Rule, a.Level, facts})
	fingerprint := hash(string(body))
	id := "j_" + hash(runID+"\x00"+kind+"\x00"+e.ID+"\x00"+a.ID)
	state := "queued"
	if scope == "sensors" {
		var seen int
		err := tx.QueryRowContext(ctx, "SELECT 1 FROM omamori_workflow_queue WHERE fingerprint=? AND state='reviewed' AND updated_ns>=? LIMIT 1", fingerprint, observed.Add(-15*time.Minute).UnixNano()).Scan(&seen)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, false, dbError(ctx, err)
		}
		if seen == 1 {
			state = "grouped"
		}
	}
	r, err := tx.ExecContext(ctx, `INSERT INTO omamori_workflow_queue(job_id,scope,kind,run_id,event_id,alert_id,signal,priority,fingerprint,queued_ns,updated_ns,state) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(job_id) DO NOTHING`, id, scope, kind, runID, e.ID, a.ID, a.Rule, priority, fingerprint, observed.UnixNano(), observed.UnixNano(), state)
	if err != nil {
		return false, false, dbError(ctx, err)
	}
	n, err := r.RowsAffected()
	return true, n == 1, err
}
func capWorkflow(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE omamori_workflow_queue SET state='backlog limit',updated_ns=? WHERE state='queued' AND seq<=(SELECT seq FROM omamori_workflow_queue WHERE state='queued' ORDER BY seq DESC LIMIT 1 OFFSET ?)`, now.UnixNano(), workflowQueueLimit)
	if err != nil {
		return dbError(ctx, err)
	}
	return nil
}
func (db *DB) enqueueSensorWorkflow(ctx context.Context, tx *sql.Tx, in RunInput) error {
	if db.driver != "sqlite" || in.Mode != "sensor-watch" || len(in.Alerts) == 0 {
		return nil
	}
	byID := make(map[string]Event, len(in.Events))
	for _, e := range in.Events {
		byID[e.ID] = e
	}
	now := time.Now().UTC()
	for _, a := range in.Alerts {
		if len(a.EventIDs) != 1 {
			continue
		}
		e, ok := byID[a.EventIDs[0]]
		if !ok || e.Source != "suricata" && e.Source != "wazuh" {
			continue
		}
		if _, _, err := db.enqueueWorkflow(ctx, tx, e.Source, e, a, in.ID, now); err != nil {
			return err
		}
	}
	return capWorkflow(ctx, tx, now)
}

// QueueInvestigation is an explicit operator action on an already committed run.
// Reopening another page or retrying reuses the same job keys.
func (db *DB) QueueInvestigation(ctx context.Context, runID, kind string) (WorkflowReceipt, error) {
	var receipt WorkflowReceipt
	if db.driver != "sqlite" || !identifier.MatchString(runID) {
		return receipt, ErrInvalid
	}
	r, err := db.GetRun(ctx, runID)
	if err != nil {
		return receipt, err
	}
	if kind == "" {
		switch r.Mode {
		case "tool-review":
			err = db.sql.QueryRowContext(ctx, "SELECT source FROM omamori_events WHERE run_id=? ORDER BY event_id LIMIT 1", runID).Scan(&kind)
			if errors.Is(err, sql.ErrNoRows) {
				return receipt, nil
			}
			if err != nil {
				return receipt, dbError(ctx, err)
			}
		case "patch-review", "detect":
			kind = r.Mode
		default:
			return receipt, ErrInvalid
		}
	}
	expected := "tool-review"
	switch kind {
	case "detect", "forensics":
		expected = "detect"
	case "patch-review":
		expected = "patch-review"
	case "trivy", "clamav", "sandbox", "misp", "stix":
	default:
		return receipt, nil
	}
	if r.Mode != expected {
		return receipt, ErrInvalid
	}
	if len(r.Analysis) > 0 {
		receipt.AlreadyAnalyzed = true
		return receipt, nil
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return receipt, dbError(ctx, err)
	}
	defer tx.Rollback()
	// Filter before reading payloads so unrelated records do not consume the
	// review limit. The ceiling applies to explicit source evidence references.
	cond := `a.level IN ('high','critical')`
	switch kind {
	case "trivy":
		cond = `(a.level IN ('high','critical') OR (a.alert_id IS NOT NULL AND json_extract(e.document,'$.fields.cisa_kev')='listed'))`
	case "clamav", "sandbox":
		cond = `a.alert_id IS NOT NULL AND COALESCE(json_extract(e.document,'$.fields.signature'),'')<>''`
	case "misp", "stix":
		cond = `json_extract(e.document,'$.fields.status_at_review')='active'`
	case "patch-review":
		cond = `json_extract(e.document,'$.fields.state') IN ('still_reported','newly_reported','needs_review','open')`
	}
	source := ""
	args := []any{runID}
	if kind != "detect" && kind != "forensics" {
		source = " AND e.source=?"
		args = append(args, kind)
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.document,a.document FROM omamori_events e LEFT JOIN omamori_alert_events l ON l.run_id=e.run_id AND l.event_id=e.event_id LEFT JOIN omamori_alerts a ON a.run_id=l.run_id AND a.alert_id=l.alert_id WHERE e.run_id=?`+source+" AND "+cond+` ORDER BY CASE a.level WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,e.event_id,a.alert_id LIMIT 129`, args...)
	if err != nil {
		return receipt, dbError(ctx, err)
	}
	type pair struct {
		e Event
		a Alert
	}
	var pairs []pair
	for rows.Next() {
		var doc string
		var adoc sql.NullString
		var p pair
		if err := rows.Scan(&doc, &adoc); err != nil || json.Unmarshal([]byte(doc), &p.e) != nil || adoc.Valid && json.Unmarshal([]byte(adoc.String), &p.a) != nil {
			rows.Close()
			return receipt, ErrDatabase
		}
		pairs = append(pairs, p)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return receipt, dbError(ctx, err)
	}
	receipt.Capped = len(pairs) > workflowImportLimit
	now := time.Now().UTC()
	for _, p := range pairs[:min(len(pairs), workflowImportLimit)] {
		ok, added, err := db.enqueueWorkflow(ctx, tx, kind, p.e, p.a, runID, now)
		if err != nil {
			return WorkflowReceipt{}, err
		}
		if ok {
			receipt.Eligible++
		}
		if added {
			receipt.Added++
		}
	}
	if err := capWorkflow(ctx, tx, now); err != nil {
		return WorkflowReceipt{}, err
	}
	if err := tx.Commit(); err != nil {
		return WorkflowReceipt{}, dbError(ctx, err)
	}
	return receipt, nil
}

// BindWorkflowGrant captures both insertion high-watermarks together while the
// writer lock is held. Sequence numbers survive deleted rows and clock changes.
// V4 sources have no receipt and are consequently eligible only for local review.
func (db *DB) BindWorkflowGrant(ctx context.Context, host string, st AIState, grant string) (AIState, error) {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return st, dbError(ctx, err)
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='omamori_workflow_queue'),0),COALESCE((SELECT seq FROM sqlite_sequence WHERE name='omamori_workflow_sources'),0)`).Scan(&st.WorkflowFence, &st.WorkflowSourceFence)
	if err != nil {
		return st, dbError(ctx, err)
	}
	st.WorkflowGrant = grant
	if err := db.writeAIState(ctx, tx, host, st.Cursor, st); err != nil {
		return st, err
	}
	return st, tx.Commit()
}

func (db *DB) WorkflowSourceReceipt(ctx context.Context, runID string) (int64, time.Time, error) {
	var ordinal, ns int64
	if err := db.sql.QueryRowContext(ctx, "SELECT seq,stored_ns FROM omamori_workflow_sources WHERE run_id=?", runID).Scan(&ordinal, &ns); err != nil {
		return 0, time.Time{}, dbError(ctx, err)
	}
	return ordinal, time.Unix(0, ns).UTC(), nil
}

func (db *DB) WorkflowCounts(ctx context.Context) (WorkflowCounts, error) {
	var n WorkflowCounts
	rows, err := db.sql.QueryContext(ctx, "SELECT state,COUNT(*) FROM omamori_workflow_queue GROUP BY state")
	if err != nil {
		return n, dbError(ctx, err)
	}
	defer rows.Close()
	for rows.Next() {
		var state string
		var count int64
		if err := rows.Scan(&state, &count); err != nil {
			return n, dbError(ctx, err)
		}
		switch state {
		case "queued":
			n.Pending += count
		case "reviewed":
			n.Reviewed += count
		case "grouped":
			n.Grouped += count
		default:
			n.Skipped += count
		}
	}
	if err := rows.Err(); err != nil {
		return n, dbError(ctx, err)
	}
	return n, nil
}

// WorkflowBatch picks one real source run. Near-identical sensor reports in
// different batches are marked grouped only after their representative was reviewed.
func (db *DB) WorkflowBatch(ctx context.Context, scope string, since, storedSince time.Time, fence, sourceFence int64, now time.Time, limit int) ([]WorkflowJob, error) {
	if limit < 1 || limit > 32 || fence < 0 {
		return nil, ErrInvalid
	}
	allowed := "scope='sensors'"
	switch scope {
	case "native+sensors":
	case "native+investigations":
		allowed = "scope IN ('sensors','investigations')"
	case "native", "":
		return nil, nil
	default:
		return nil, ErrInvalid
	}
	var pending int
	err := db.sql.QueryRowContext(ctx, "SELECT 1 FROM omamori_workflow_queue WHERE state='queued' AND "+allowed+" LIMIT 1").Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, dbError(ctx, err)
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return nil, dbError(ctx, err)
	}
	defer tx.Rollback()
	low := int64(0)
	if !since.IsZero() {
		low = since.UnixNano()
	}
	outside := "seq<=? OR queued_ns<?"
	args := []any{now.UnixNano(), fence, low}
	if !storedSince.IsZero() {
		outside += " OR NOT EXISTS (SELECT 1 FROM omamori_workflow_sources r WHERE r.run_id=omamori_workflow_queue.run_id AND r.seq>? AND r.stored_ns>=?)"
		args = append(args, sourceFence, storedSince.UnixNano())
	}
	if _, err := tx.ExecContext(ctx, "UPDATE omamori_workflow_queue SET state='outside scope',updated_ns=? WHERE state='queued' AND "+allowed+" AND ("+outside+")", args...); err != nil {
		return nil, dbError(ctx, err)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE omamori_workflow_queue SET state='expired',updated_ns=? WHERE state='queued' AND "+allowed+" AND queued_ns<?", now.UnixNano(), now.Add(-24*time.Hour).UnixNano()); err != nil {
		return nil, dbError(ctx, err)
	}
	var run, kind string
	err = tx.QueryRowContext(ctx, "SELECT run_id,kind FROM omamori_workflow_queue WHERE state='queued' AND "+allowed+" ORDER BY priority DESC,seq LIMIT 1").Scan(&run, &kind)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, tx.Commit()
	}
	if err != nil {
		return nil, dbError(ctx, err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT q.seq,q.job_id,q.scope,q.kind,q.run_id,q.event_id,q.alert_id,q.signal,q.priority,q.fingerprint,e.document FROM omamori_workflow_queue q JOIN omamori_events e ON e.run_id=q.run_id AND e.event_id=q.event_id WHERE q.state='queued' AND q.run_id=? AND q.kind=? ORDER BY q.priority DESC,q.seq LIMIT 128`, run, kind)
	if err != nil {
		return nil, dbError(ctx, err)
	}
	var result []WorkflowJob
	fingerprints := map[string]bool{}
	events := map[string]bool{}
	for rows.Next() {
		var j WorkflowJob
		var doc string
		if err := rows.Scan(&j.Seq, &j.ID, &j.Scope, &j.Kind, &j.RunID, &j.EventID, &j.AlertID, &j.Signal, &j.Priority, &j.Fingerprint, &doc); err != nil || json.Unmarshal([]byte(doc), &j.Event) != nil {
			rows.Close()
			return nil, ErrDatabase
		}
		if events[j.EventID] || j.Scope == "sensors" && fingerprints[j.Fingerprint] {
			continue
		}
		events[j.EventID], fingerprints[j.Fingerprint] = true, true
		result = append(result, j)
		if len(result) == limit {
			break
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, dbError(ctx, err)
	}
	return result, tx.Commit()
}

// FinishWorkflow makes annotation alerts and their case-linkable references
// atomically. Imported evidence and original immutable run digests stay intact.
func (db *DB) FinishWorkflow(ctx context.Context, hostID string, st AIState, jobs []WorkflowJob, findings []AIFinding, provider, model, status string, now time.Time) error {
	if len(jobs) == 0 || len(jobs) > 32 || len(findings) > 3 || !identifier.MatchString(hostID) || !slices.Contains([]string{"reviewed", "unsafe packet", "insufficient facts"}, status) {
		return ErrInvalid
	}
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return dbError(ctx, err)
	}
	defer tx.Rollback()
	runID := WorkflowRunID(hostID)
	byID := map[string]WorkflowJob{}
	for _, j := range jobs {
		if j.RunID != jobs[0].RunID || j.Kind != jobs[0].Kind {
			return ErrInvalid
		}
		res, err := tx.ExecContext(ctx, "UPDATE omamori_workflow_queue SET state=?,updated_ns=? WHERE job_id=? AND state='queued'", status, now.UnixNano(), j.ID)
		if err != nil {
			return dbError(ctx, err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrConflict
		}
		byID[j.EventID] = j
		if status == "reviewed" && j.Scope == "sensors" {
			_, err = tx.ExecContext(ctx, `UPDATE omamori_workflow_queue SET state='grouped',updated_ns=? WHERE fingerprint=? AND scope='sensors' AND state='queued' AND queued_ns>=?`, now.UnixNano(), j.Fingerprint, now.Add(-15*time.Minute).UnixNano())
			if err != nil {
				return dbError(ctx, err)
			}
		}
	}
	if len(findings) > 0 {
		var mode, digest string
		err := tx.QueryRowContext(ctx, "SELECT mode,digest FROM omamori_runs WHERE id=?", runID).Scan(&mode, &digest)
		if errors.Is(err, sql.ErrNoRows) {
			_, err = db.insertRun(ctx, tx, RunInput{ID: runID, Mode: WorkflowMode, Label: "Checked workflow triage", Made: now}, "")
		} else if err == nil && (mode != WorkflowMode || digest != "") {
			return ErrConflict
		}
		if err != nil {
			return dbError(ctx, err)
		}
	}
	var nEvents, nAlerts int
	for _, finding := range findings {
		a := finding.Alert
		if len(a.EventIDs) == 0 || len(a.EventIDs) > 32 {
			return ErrInvalid
		}
		// A pointer event holds only the location in the originating run. Its
		// timestamps and source reference let existing case timelines link it.
		a.ID = "wf_" + hash(jobs[0].RunID+"\x00"+a.ID)
		a.RunID = runID
		a.Title = "AI triage · " + jobs[0].Kind
		if a.Group == nil {
			a.Group = map[string]string{}
		}
		a.Group["assessment"] = "prioritized source finding"
		exists, err := db.hostRecordExists(ctx, tx, runID, a.ID, true)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		var links []string
		for _, id := range a.EventIDs {
			j, ok := byID[id]
			if !ok {
				return ErrInvalid
			}
			pointer := "we_" + hash(j.RunID+"\x00"+id+"\x00"+j.AlertID)
			links = append(links, pointer)
			exists, err := db.hostRecordExists(ctx, tx, runID, pointer, false)
			if err != nil {
				return err
			}
			if exists {
				continue
			}
			fields := map[string]string{"source_run_id": j.RunID, "source_event_id": id, "source_alert_id": j.AlertID, "workflow_type": j.Kind}
			ev := Event{ID: pointer, RunID: runID, Source: "workflow-reference", Time: j.Event.Time, Ref: j.RunID + "/" + id + " · " + j.Event.Ref, Fields: fields}
			ev, err = normalizeEvent(ev)
			if err != nil {
				return err
			}
			if err = db.insertRecords(ctx, tx, runID, []Event{ev}, nil); err != nil {
				return err
			}
			nEvents++
		}
		a.EventIDs = links
		a, err = normalizeAlert(a, nil)
		if err != nil {
			return err
		}
		if err = db.insertRecords(ctx, tx, runID, nil, []Alert{a}); err != nil {
			return err
		}
		if err = db.addInbox(ctx, tx, runID, a, "workflow", provider, model, finding.Reason, hash("workflow"+finding.Fingerprint), now); err != nil {
			return err
		}
		nAlerts++
	}
	if nEvents+nAlerts > 0 {
		if _, err := tx.ExecContext(ctx, "UPDATE omamori_runs SET event_count=event_count+?,alert_count=alert_count+? WHERE id=?", nEvents, nAlerts, runID); err != nil {
			return dbError(ctx, err)
		}
	}
	st.Findings += int64(nAlerts)
	if err := db.writeAIState(ctx, tx, hostID, st.Cursor, st); err != nil {
		return err
	}
	return tx.Commit()
}
