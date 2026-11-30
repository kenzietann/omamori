package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReadonlyStoreCannotMigrateOrWrite(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "native.db")
	if _, err := OpenReadOnlySQLite(ctx, path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	original, err := Open(ctx, Config{Driver: "sqlite", DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	if _, err := original.sql.Exec("DELETE FROM omamori_schema WHERE version>1"); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReadOnlySQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.sql.Exec("DELETE FROM omamori_schema"); err == nil {
		t.Fatal("read-only store accepted a write")
	}
	r.Close()
	var version int
	if err := original.sql.QueryRow("SELECT MAX(version) FROM omamori_schema").Scan(&version); err != nil || version != 1 {
		t.Fatal(version, err)
	}
	if _, err := original.sql.Exec("INSERT INTO omamori_schema(version,applied_ns) VALUES(99,0)"); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReadOnlySQLite(ctx, path); !errors.Is(err, ErrVersion) {
		t.Fatal(err)
	}
}
