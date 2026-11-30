package store

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
)

// OpenReadOnlySQLite reads an existing local store without creating its database
// or applying a schema migration. A missing file retains os.ErrNotExist so the
// SIEM can distinguish first setup from an unreadable store.
func OpenReadOnlySQLite(ctx context.Context, path string) (*DB, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	full, err := filepath.Abs(path)
	if err != nil || path == "" {
		return nil, ErrConfig
	}
	info, err := os.Lstat(full)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrConfig
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(full)}
	q := u.Query()
	q.Set("mode", "ro")
	q.Add("_pragma", "query_only(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	conn, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, dbError(ctx, err)
	}
	conn.SetMaxOpenConns(1)
	if err := conn.PingContext(ctx); err != nil {
		conn.Close()
		return nil, dbError(ctx, err)
	}
	var version int
	if err := conn.QueryRowContext(ctx, "SELECT COALESCE(MAX(version),0) FROM omamori_schema").Scan(&version); err != nil {
		conn.Close()
		return nil, dbError(ctx, err)
	}
	if version < 1 || version > schemaVersion {
		conn.Close()
		return nil, ErrVersion
	}
	return &DB{sql: conn, driver: "sqlite"}, nil
}
