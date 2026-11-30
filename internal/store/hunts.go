package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const huntsSchema = "CREATE TABLE IF NOT EXISTS omamori_saved_hunts (name_key VARCHAR(64) PRIMARY KEY, name $TEXT NOT NULL, hypothesis $TEXT NOT NULL, kind VARCHAR(8) NOT NULL, filters $TEXT NOT NULL, window_sec BIGINT NOT NULL)"

type SavedHunt struct {
	Name, Hypothesis, Kind string
	Query                  Query
	Window                 time.Duration
}

func huntName(name string) (string, error) {
	name = strings.TrimSpace(name)
	// Names are mutable-record identifiers. Redacting two names to the same placeholder
	// would let a lookup or removal address the wrong saved definition.
	if cleanText(name) != name {
		return "", fmt.Errorf("%w: choose a hunt name without secrets, personal identifiers or control characters", ErrInvalid)
	}
	if name == "" || utf8.RuneCountInString(name) > 80 || strings.IndexFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
		return "", ErrInvalid
	}
	return name, nil
}

func (db *DB) SaveHunt(ctx context.Context, h SavedHunt) error {
	var err error
	if h.Name, err = huntName(h.Name); err != nil {
		return err
	}
	h.Hypothesis = strings.TrimSpace(cleanText(h.Hypothesis))
	if utf8.RuneCountInString(h.Hypothesis) > 500 || h.Kind != "events" && h.Kind != "alerts" || h.Window < 0 || h.Window > 365*24*time.Hour || h.Window%time.Second != 0 || h.Window > 0 && (!h.Query.From.IsZero() || !h.Query.To.IsZero()) {
		return ErrInvalid
	}
	if h.Query.Status != "" {
		return ErrInvalid
	}
	h.Query.Limit, h.Query.Offset = 0, 0
	if h.Query, err = normalizeQuery(h.Query); err != nil {
		return err
	}
	if !h.Query.From.IsZero() {
		h.Query.From = stamp(h.Query.From)
	}
	if !h.Query.To.IsZero() {
		h.Query.To = stamp(h.Query.To)
	}
	data, err := json.Marshal(h.Query)
	if err != nil {
		return ErrInvalid
	}
	_, err = db.sql.ExecContext(ctx, db.bind("INSERT INTO omamori_saved_hunts(name_key,name,hypothesis,kind,filters,window_sec) VALUES(?,?,?,?,?,?)"), hash(strings.ToLower(h.Name)), h.Name, h.Hypothesis, h.Kind, string(data), int64(h.Window/time.Second))
	if err != nil {
		old, lookupErr := db.GetHunt(ctx, h.Name)
		if lookupErr == nil {
			if old.Kind == h.Kind && old.Hypothesis == h.Hypothesis && old.Window == h.Window && old.Query == h.Query {
				return nil
			}
			return fmt.Errorf("%w: that hunt name already has different filters or a different hypothesis", ErrConflict)
		}
		return dbError(ctx, err)
	}
	return nil
}

func readHunt(row scanner) (SavedHunt, error) {
	var h SavedHunt
	var doc string
	var seconds int64
	if err := row.Scan(&h.Name, &h.Hypothesis, &h.Kind, &doc, &seconds); err != nil {
		return h, err
	}
	if json.Unmarshal([]byte(doc), &h.Query) != nil || seconds < 0 || seconds > 365*24*3600 {
		return h, ErrDatabase
	}
	h.Window = time.Duration(seconds) * time.Second
	return h, nil
}

const huntColumns = "name,hypothesis,kind,filters,window_sec"

func (db *DB) GetHunt(ctx context.Context, name string) (SavedHunt, error) {
	name, err := huntName(name)
	if err != nil {
		return SavedHunt{}, err
	}
	h, err := readHunt(db.sql.QueryRowContext(ctx, db.bind("SELECT "+huntColumns+" FROM omamori_saved_hunts WHERE name_key=?"), hash(strings.ToLower(name))))
	if err != nil {
		return SavedHunt{}, dbError(ctx, err)
	}
	return h, nil
}

func (db *DB) ListHunts(ctx context.Context, limit, offset int) ([]SavedHunt, error) {
	if limit < 1 || limit > 100 || offset < 0 || offset > 1_000_000 {
		return nil, ErrInvalid
	}
	rows, err := db.sql.QueryContext(ctx, db.bind("SELECT "+huntColumns+" FROM omamori_saved_hunts ORDER BY name,name_key LIMIT ? OFFSET ?"), limit, offset)
	if err != nil {
		return nil, dbError(ctx, err)
	}
	defer rows.Close()
	var out []SavedHunt
	for rows.Next() {
		h, err := readHunt(rows)
		if err != nil {
			return nil, dbError(ctx, err)
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, dbError(ctx, err)
	}
	return out, nil
}

func (db *DB) RemoveHunt(ctx context.Context, name string) error {
	name, err := huntName(name)
	if err != nil {
		return err
	}
	result, err := db.sql.ExecContext(ctx, db.bind("DELETE FROM omamori_saved_hunts WHERE name_key=?"), hash(strings.ToLower(name)))
	if err != nil {
		return dbError(ctx, err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return dbError(ctx, err)
	}
	if count == 0 {
		return ErrNotFound
	}
	return nil
}
