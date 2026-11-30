package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// A nullable unique lock prevents concurrent dispatches even from different cases or processes.
const containmentSchema = `CREATE TABLE IF NOT EXISTS omamori_containment (
id VARCHAR(80) PRIMARY KEY, case_id VARCHAR(80) NOT NULL, tenant VARCHAR(80) NOT NULL, device VARCHAR(80) NOT NULL,
operation VARCHAR(20) NOT NULL, reason $TEXT NOT NULL, state VARCHAR(20) NOT NULL, provider_id VARCHAR(80) NOT NULL,
detail $TEXT NOT NULL, active_device VARCHAR(170) UNIQUE, version BIGINT NOT NULL, created_ns BIGINT NOT NULL, updated_ns BIGINT NOT NULL,
FOREIGN KEY(case_id) REFERENCES omamori_cases(id))`

type ContainmentReceipt struct {
	ID, CaseID, Tenant, Device, Operation, Reason, State, ProviderID, Detail string
	Version                                                                  int
	Created, Updated                                                         time.Time
}

func ContainmentTerminal(state string) bool {
	switch state {
	case "Succeeded", "Failed", "TimeOut", "Cancelled", "Rejected", "Reconciled":
		return true
	}
	return false
}

const receiptColumns = "id,case_id,tenant,device,operation,reason,state,provider_id,detail,version,created_ns,updated_ns"

func readReceipt(row scanner) (ContainmentReceipt, error) {
	var r ContainmentReceipt
	var created, updated int64
	err := row.Scan(&r.ID, &r.CaseID, &r.Tenant, &r.Device, &r.Operation, &r.Reason, &r.State, &r.ProviderID, &r.Detail, &r.Version, &created, &updated)
	r.Created, r.Updated = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	return r, err
}

func (db *DB) GetReceipt(ctx context.Context, caseID, id string) (ContainmentReceipt, error) {
	r, err := readReceipt(db.sql.QueryRowContext(ctx, db.bind("SELECT "+receiptColumns+" FROM omamori_containment WHERE case_id=? AND id=?"), caseID, id))
	if err != nil {
		return r, dbError(ctx, err)
	}
	return r, nil
}

func (db *DB) CaseReceipts(ctx context.Context, caseID string, limit, offset int) ([]ContainmentReceipt, error) {
	if !identifier.MatchString(caseID) || limit < 1 || limit > 100 || offset < 0 || offset > 1_000_000 {
		return nil, ErrInvalid
	}
	rows, err := db.sql.QueryContext(ctx, db.bind("SELECT "+receiptColumns+" FROM omamori_containment WHERE case_id=? ORDER BY created_ns DESC,id DESC LIMIT ? OFFSET ?"), caseID, limit, offset)
	if err != nil {
		return nil, dbError(ctx, err)
	}
	defer rows.Close()
	var result []ContainmentReceipt
	for rows.Next() {
		r, err := readReceipt(rows)
		if err != nil {
			return nil, dbError(ctx, err)
		}
		result = append(result, r)
	}
	if err := rows.Err(); err != nil {
		return nil, dbError(ctx, err)
	}
	return result, nil
}

func (db *DB) ReserveReceipt(ctx context.Context, caseID, tenant, device, op, reason string) (ContainmentReceipt, error) {
	r := ContainmentReceipt{}
	if op != "Isolate" && op != "Unisolate" || !identifier.MatchString(caseID) || !identifier.MatchString(tenant) || !identifier.MatchString(device) || strings.TrimSpace(reason) == "" || len(reason) > 4096 {
		return r, ErrInvalid
	}
	if _, err := db.GetCase(ctx, caseID); err != nil {
		return r, err
	}
	id, err := randomID("act_")
	if err != nil {
		return r, err
	}
	now := time.Now().UTC()
	lock := strings.ToLower(tenant + "/" + device)
	r = ContainmentReceipt{ID: id, CaseID: caseID, Tenant: tenant, Device: device, Operation: op, Reason: cleanText(reason), State: "Submitting", Version: 1, Created: now, Updated: now}
	_, err = db.sql.ExecContext(ctx, db.bind(`INSERT INTO omamori_containment(id,case_id,tenant,device,operation,reason,state,provider_id,detail,active_device,version,created_ns,updated_ns) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`), r.ID, caseID, tenant, device, op, r.Reason, r.State, "", "", lock, 1, now.UnixNano(), now.UnixNano())
	if err != nil {
		var occupied string
		if lookup := db.sql.QueryRowContext(ctx, db.bind("SELECT id FROM omamori_containment WHERE active_device=?"), lock).Scan(&occupied); lookup == nil {
			return ContainmentReceipt{}, errors.New("a containment action for this device is unresolved. Check receipt " + occupied + " before starting another action")
		}
		return ContainmentReceipt{}, dbError(ctx, err)
	}
	return r, nil
}

// UpdateReceipt uses the previously observed version so a slower poll cannot replace a terminal result.
func (db *DB) UpdateReceipt(ctx context.Context, r ContainmentReceipt, state, id, detail string) (ContainmentReceipt, error) {
	if ContainmentTerminal(r.State) || r.ProviderID != "" && id != r.ProviderID || r.State == "InProgress" && state == "Pending" {
		return r, ErrConflict
	}
	switch state {
	case "Pending", "InProgress", "Succeeded", "Failed", "TimeOut", "Cancelled":
		if !identifier.MatchString(id) {
			return r, ErrInvalid
		}
	case "Unknown", "Rejected", "Reconciled":
		if id != "" || r.State != "Submitting" && r.State != "Unknown" {
			return r, ErrInvalid
		}
	default:
		return r, ErrInvalid
	}
	var lock sql.NullString
	if !ContainmentTerminal(state) {
		lock = sql.NullString{String: strings.ToLower(r.Tenant + "/" + r.Device), Valid: true}
	}
	now := time.Now().UTC()
	detail = cleanText(detail)
	res, err := db.sql.ExecContext(ctx, db.bind(`UPDATE omamori_containment SET state=?,provider_id=?,detail=?,active_device=?,version=version+1,updated_ns=? WHERE case_id=? AND id=? AND version=?`), state, id, detail, lock, now.UnixNano(), r.CaseID, r.ID, r.Version)
	if err != nil {
		return r, dbError(ctx, err)
	}
	count, err := res.RowsAffected()
	if err != nil {
		return r, ErrDatabase
	}
	if count != 1 {
		return r, ErrConflict
	}
	r.State, r.ProviderID, r.Detail, r.Updated, r.Version = state, id, detail, now, r.Version+1
	return r, nil
}
