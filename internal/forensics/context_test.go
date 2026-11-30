package forensics

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/rules"
)

type cancelOnRead struct {
	io.Reader
	cancel context.CancelFunc
}

func (r cancelOnRead) Read(data []byte) (int, error) {
	n, err := r.Reader.Read(data)
	r.cancel()
	return n, err
}

func TestForensicCancellationDiscardsPartialEvidence(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	info, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := collector{ctx: ctx, options: Options{Year: 2026, Location: time.UTC}}
	err = c.read(cancelOnRead{strings.NewReader(strings.Repeat("a", 10000)), cancel}, info, "file", pattern{kind: KindAccounts})
	if !errors.Is(err, context.Canceled) || len(c.result.Manifest.Entries) > 0 {
		t.Fatalf("partial manifest: %+v, error: %v", c.result.Manifest, err)
	}
	if _, err := RunContext(ctx, "missing", rules.Set{}, "", Options{}, time.Time{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled collection: %v", err)
	}
}
