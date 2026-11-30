package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/nativereview"
)

// AIWindow joins only indexed coarse field hashes in its population scan. It
// reads event documents after stratification, within the same consistent snapshot.
func (db *DB) AIWindow(ctx context.Context, id string, cursor int64, since time.Time, withOverlap bool) (AIWindow, error) {
	win := AIWindow{Start: cursor, End: cursor}
	tx, err := db.sql.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return win, dbError(ctx, err)
	}
	defer tx.Rollback()
	win.End, err = aiHead(ctx, tx, db.bind, id, cursor)
	if err != nil || win.End == cursor {
		return win, err
	}
	var cutoff int64
	if !since.IsZero() {
		cutoff = since.UnixNano()
	}
	lo := max(cursor, win.End-aiQueueLimit)
	positions, meta, coarseKeys, freq, distinct, err := db.aiPopulation(ctx, tx, id, lo, win.End, cutoff)
	if err != nil {
		return win, err
	}
	win.Population = len(positions)
	if len(positions) == 0 {
		return win, nil
	}
	if withOverlap && cursor > 0 {
		win.Records, err = db.aiApprovedOverlap(ctx, tx, id, cursor, cutoff, freq)
		if err != nil {
			return win, err
		}
	}
	chosen := nativereview.Stratify(meta, AIWindowLimit-len(win.Records))
	represented := map[nativereview.Signature]bool{}
	for _, i := range chosen {
		represented[meta[i].Signature] = true
	}
	win.OmittedBehaviors = distinct - len(represented)
	for part := range slices.Chunk(chosen, 256) {
		args := []any{id}
		byPosition := make(map[int64]int, len(part))
		for _, i := range part {
			ordinal := positions[i]
			args = append(args, ordinal)
			byPosition[ordinal] = i
		}
		marks := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		read, err := db.aiDocuments(ctx, tx, "q.run_id=? AND q.ordinal IN ("+marks+")", args)
		if err != nil {
			return win, err
		}
		for _, r := range read {
			m := meta[byPosition[r.Ordinal]]
			r.Similar, r.NativeCandidate, r.RuleMatch = freq[coarseKeys[byPosition[r.Ordinal]]], m.Candidate, m.Rule
			win.Records = append(win.Records, r)
		}
	}
	return win, tx.Commit()
}

const coarseWindowSQL = `SELECT q.ordinal,q.observed_ns,e.source,
 COALESCE(ac.value_hash,''),COALESCE(ou.value_hash,''),COALESCE(sv.value_hash,''),COALESCE(pr.value_hash,''),COALESCE(lv.value_hash,''),
 COALESCE(cm.value_hash,''),COALESCE(us.value_hash,''),COALESCE(si.value_hash,''),COALESCE(di.value_hash,''),COALESCE(fl.value_hash,''),COALESCE(tu.value_hash,''),
 CASE WHEN EXISTS(SELECT 1 FROM omamori_host_candidates hc WHERE hc.run_id=q.run_id AND hc.event_id=q.event_id) THEN 1 ELSE 0 END,
 CASE WHEN EXISTS(SELECT 1 FROM omamori_alert_events l JOIN omamori_ai_inbox i ON i.run_id=l.run_id AND i.alert_id=l.alert_id WHERE l.run_id=q.run_id AND l.event_id=q.event_id AND i.origin='rule') THEN 1 ELSE 0 END
 FROM omamori_ai_queue q JOIN omamori_events e ON e.run_id=q.run_id AND e.event_id=q.event_id
 LEFT JOIN omamori_event_fields ac ON ac.run_id=q.run_id AND ac.event_id=q.event_id AND ac.field_name='action'
 LEFT JOIN omamori_event_fields ou ON ou.run_id=q.run_id AND ou.event_id=q.event_id AND ou.field_name='outcome'
 LEFT JOIN omamori_event_fields sv ON sv.run_id=q.run_id AND sv.event_id=q.event_id AND sv.field_name='service'
 LEFT JOIN omamori_event_fields pr ON pr.run_id=q.run_id AND pr.event_id=q.event_id AND pr.field_name='process'
 LEFT JOIN omamori_event_fields lv ON lv.run_id=q.run_id AND lv.event_id=q.event_id AND lv.field_name='log_level'
 LEFT JOIN omamori_event_fields cm ON cm.run_id=q.run_id AND cm.event_id=q.event_id AND cm.field_name='command'
 LEFT JOIN omamori_event_fields us ON us.run_id=q.run_id AND us.event_id=q.event_id AND us.field_name='user'
 LEFT JOIN omamori_event_fields si ON si.run_id=q.run_id AND si.event_id=q.event_id AND si.field_name='src_ip'
 LEFT JOIN omamori_event_fields di ON di.run_id=q.run_id AND di.event_id=q.event_id AND di.field_name='dst_ip'
 LEFT JOIN omamori_event_fields fl ON fl.run_id=q.run_id AND fl.event_id=q.event_id AND fl.field_name='file'
 LEFT JOIN omamori_event_fields tu ON tu.run_id=q.run_id AND tu.event_id=q.event_id AND tu.field_name='target_user'
 WHERE q.run_id=? AND q.ordinal>? AND q.ordinal<=? AND q.observed_ns>=? ORDER BY q.ordinal LIMIT ?`

func (db *DB) aiPopulation(ctx context.Context, tx *sql.Tx, id string, low, high, cutoff int64) ([]int64, []nativereview.Stratum, []nativereview.Signature, map[nativereview.Signature]int, int, error) {
	rows, err := tx.QueryContext(ctx, db.bind(coarseWindowSQL), id, low, high, cutoff, aiQueueLimit)
	if err != nil {
		return nil, nil, nil, nil, 0, dbError(ctx, err)
	}
	defer rows.Close()
	var positions []int64
	var coarseKeys []nativereview.Signature
	detailCounts := map[nativereview.Signature]int{}
	var meta []nativereview.Stratum
	frequencies := make(map[nativereview.Signature]int)
	empty, login, creation, failure := hash(""), hash("login"), hash("user_created"), hash("failure")
	for rows.Next() {
		var ordinal, observed int64
		var source string
		var digests [5]string
		var detail [6]string
		var candidate, matched int
		if err := rows.Scan(&ordinal, &observed, &source, &digests[0], &digests[1], &digests[2], &digests[3], &digests[4], &detail[0], &detail[1], &detail[2], &detail[3], &detail[4], &detail[5], &candidate, &matched); err != nil {
			return nil, nil, nil, nil, 0, dbError(ctx, err)
		}
		for i, d := range digests {
			if d == empty {
				digests[i] = ""
			}
		}
		key := nativereview.IndexedSignature(source, digests)
		behavior := nativereview.IndexedBehavior(key, detail)
		detailCounts[behavior]++
		coarseKeys = append(coarseKeys, key)
		signal := candidate > 0 || digests[0] == login || digests[0] == creation || digests[1] == failure
		meta = append(meta, nativereview.Stratum{Signature: behavior, Observed: observed, Rule: matched > 0, Candidate: signal})
		positions = append(positions, ordinal)
		frequencies[key]++
	}
	if err := rows.Err(); err != nil {
		return nil, nil, nil, nil, 0, dbError(ctx, err)
	}
	for i := range meta {
		meta[i].Frequency = detailCounts[meta[i].Signature]
	}
	return positions, meta, coarseKeys, frequencies, len(detailCounts), nil
}

// Use just the actual, durably recorded previous selections. The acquisition
// time cutoff is required for overlap too when the provider is remote.
func (db *DB) aiApprovedOverlap(ctx context.Context, tx *sql.Tx, id string, cursor, cutoff int64, freq map[nativereview.Signature]int) ([]AIRecord, error) {
	var data string
	if err := tx.QueryRowContext(ctx, db.bind("SELECT document FROM omamori_ai_state WHERE run_id=?"), id).Scan(&data); err != nil {
		return nil, dbError(ctx, err)
	}
	var prior AIState
	if json.Unmarshal([]byte(data), &prior) != nil || len(prior.OverlapIDs) > aiOverlap {
		return nil, ErrDatabase
	}
	if prior.Cursor != cursor || len(prior.OverlapIDs) == 0 {
		return nil, nil
	}
	args := []any{id, cursor, cutoff}
	for _, k := range prior.OverlapIDs {
		args = append(args, k)
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(prior.OverlapIDs)), ",")
	out, err := db.aiDocuments(ctx, tx, "q.run_id=? AND q.ordinal<=? AND q.observed_ns>=? AND q.event_id IN ("+marks+")", args)
	for i := range out {
		out[i].Prior = true
		out[i].Similar = freq[nativereview.EventSignature(out[i].Event.Source, out[i].Event.Fields)]
	}
	return out, err
}

func (db *DB) aiDocuments(ctx context.Context, tx *sql.Tx, where string, args []any) ([]AIRecord, error) {
	rows, err := tx.QueryContext(ctx, db.bind("SELECT q.ordinal,q.observed_ns,e.document FROM omamori_ai_queue q JOIN omamori_events e ON e.run_id=q.run_id AND e.event_id=q.event_id WHERE "+where+" ORDER BY q.ordinal"), args...)
	if err != nil {
		return nil, dbError(ctx, err)
	}
	defer rows.Close()
	var out []AIRecord
	for rows.Next() {
		var rec AIRecord
		var doc string
		if err := rows.Scan(&rec.Ordinal, &rec.Observed, &doc); err != nil {
			return nil, dbError(ctx, err)
		}
		if json.Unmarshal([]byte(doc), &rec.Event) != nil {
			return nil, ErrDatabase
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, dbError(ctx, err)
	}
	return out, nil
}
