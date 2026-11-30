package hostsiem

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBadProfileKeepsLastVerifiedSetAndRecovers(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "case.db")
	current, err := LoadProfile(dsn, "journal")
	if err != nil {
		t.Fatal(err)
	}
	registered, hash, note := refreshProfile(current, "", dsn, "journal")
	if note != "" || len(registered.Set.Rules()) == 0 || hash == "" {
		t.Fatal(note)
	}
	if err := os.WriteFile(dsn+".host-rules.json", []byte("not a profile"), 0600); err != nil {
		t.Fatal(err)
	}
	same, key, note := refreshProfile(registered, hash, dsn, "journal")
	if key != hash || note == "" || same.Revision != registered.Revision {
		t.Fatal(key, note)
	}
	if err := os.Remove(dsn + ".host-rules.json"); err != nil {
		t.Fatal(err)
	}
	if _, _, note = refreshProfile(same, key, dsn, "journal"); note != "" {
		t.Fatal(note)
	}
	if _, err = os.Stat(dsn); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only profile inspection created database")
	}
}
