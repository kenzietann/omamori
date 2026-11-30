package hostsiem

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"

	"github.com/kenzietann/omamori/internal/store"
)

const (
	StoreCapBytes     int64 = 4 << 30
	ReclaimStartBytes int64 = 3584 << 20
	ReclaimGoalBytes  int64 = 3328 << 20
	minFreeBytes      int64 = 256 << 20

	PressureKeepRecent = 15 * time.Minute
	// A resumed macOS stream can replay up to 24 hours. Preserve the
	// preceding rule context for any event in that recovery interval.
	KeepRuleInputs = 24*time.Hour + historyRange

	retentionInterval = time.Minute
	reclaimPages      = 4
)

type StorageUsage struct {
	EventStoreBytes, AllocatedBytes, WALBytes, FreeBytes int64
}

func (u StorageUsage) UsedBytes() int64 { return u.EventStoreBytes + u.WALBytes }

func ReadStorageUsage(ctx context.Context, db *store.DB, path string) (StorageUsage, error) {
	var u StorageUsage
	var err error
	u.EventStoreBytes, err = db.SQLiteUsedBytes(ctx)
	if err != nil {
		return u, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return u, err
	}
	u.AllocatedBytes = info.Size()
	if wal, err := os.Stat(path + "-wal"); err == nil {
		u.WALBytes = wal.Size()
	} else if !errors.Is(err, os.ErrNotExist) {
		return u, err
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return u, err
	}
	u.FreeBytes = int64(fs.Bavail) * int64(fs.Bsize)
	return u, nil
}

func ReclaimFilters(s store.HostState, p store.HostRetentionPolicy, now time.Time, pressure bool) (diagnostics, raw store.HostReclaimFilter) {
	through := now
	if !s.LastEvent.IsZero() && s.LastEvent.Before(now) {
		through = s.LastEvent
	}
	recent := through.Add(-PressureKeepRecent)
	cutoff := now.Add(-p.RawAge)
	if pressure || cutoff.After(recent) {
		cutoff = recent
	}
	rulesSince := through.Add(-KeepRuleInputs)
	return store.HostReclaimFilter{Before: through.Add(-store.OldDiagnosticAge), KeepRuleInputsSince: rulesSince, OldMacDiagnostics: true},
		store.HostReclaimFilter{Before: cutoff, KeepRuleInputsSince: rulesSince}
}

type retentionLoop struct {
	revision                  int64
	pressure, outOfCandidates bool
	walPinned                 bool
	nextSweep, nextDiagnostic time.Time
	diagnosticAfter, rawAfter store.HostReclaimPosition
}

// maintain runs a few short transactions between batches of native collection.
// WAL cleanup reuses existing SQLite pages without rewriting the database.
func (r *retentionLoop) maintain(ctx context.Context, db *store.DB, path string, state *store.HostState, policy store.HostRetentionPolicy, u StorageUsage, now time.Time) (StorageUsage, error) {
	if r.revision != policy.Revision {
		*r = retentionLoop{revision: policy.Revision}
	}
	if !policy.Enabled || state.Version == 0 || u.FreeBytes < minFreeBytes {
		return u, nil
	}
	if u.UsedBytes() >= ReclaimStartBytes && !r.pressure {
		r.pressure, r.nextSweep = true, time.Time{}
	}
	if now.Before(r.nextSweep) {
		return u, nil
	}
	// A large WAL may be the entire reason for pressure. Release it before
	// deciding that we need to remove raw evidence.
	r.walPinned = false
	if r.pressure && u.WALBytes > 0 {
		released, err := db.TrimSQLiteWAL(ctx)
		if err != nil {
			return u, err
		}
		if u, err = ReadStorageUsage(ctx, db, path); err != nil {
			return u, err
		}
		if !released && u.WALBytes > 0 && u.UsedBytes() >= ReclaimStartBytes {
			// Deleting more rows would append to a WAL whose old frames
			// cannot be released. Wait until its reader advances.
			r.walPinned, r.nextSweep = true, now.Add(retryInterval)
			return u, nil
		}
	}
	if u.UsedBytes() <= ReclaimGoalBytes {
		r.pressure = false
	}
	diag, raw := ReclaimFilters(*state, policy, now, r.pressure)
	targetDiagnostics := state.Source == "macos" && policy.GroupMacRepeats && !now.Before(r.nextDiagnostic)
	removed := 0
	var sweepErr error
	r.outOfCandidates = false
	for range reclaimPages {
		if targetDiagnostics {
			diag.After = r.diagnosticAfter
			page, err := db.ReclaimHostPage(ctx, state.RunID, policy.Revision, diag, now)
			if err != nil {
				sweepErr = err
				break
			}
			removed += page.Removed
			if page.Removed == store.HostReclaimPageSize {
				r.diagnosticAfter = page.Last
				continue
			}
			targetDiagnostics = false
			r.diagnosticAfter = store.HostReclaimPosition{}
			r.nextDiagnostic = now.Add(5 * retentionInterval)
		}
		raw.After = r.rawAfter
		page, err := db.ReclaimHostPage(ctx, state.RunID, policy.Revision, raw, now)
		if err != nil {
			sweepErr = err
			break
		}
		removed += page.Removed
		if page.Removed < store.HostReclaimPageSize {
			r.rawAfter = store.HostReclaimPosition{}
			r.outOfCandidates = true
			break
		}
		r.rawAfter = page.Last
	}
	r.nextSweep = now.Add(retentionInterval)
	if removed > 0 {
		// The write invalidated the old history version, but left the native
		// cursor at exactly the same observation.
		fresh, err := db.HostState(ctx, state.RunID)
		if err != nil {
			return u, err
		}
		*state = fresh
		if r.pressure {
			if _, err := db.TrimSQLiteWAL(ctx); err != nil {
				return u, err
			}
		}
		u, err = ReadStorageUsage(ctx, db, path)
		if err != nil {
			return u, err
		}
		if !r.outOfCandidates {
			r.nextSweep = now.Add(time.Second)
		}
	}
	if errors.Is(sweepErr, store.ErrConflict) {
		// The operator changed or disabled the policy after we read it.
		return u, nil
	}
	return u, sweepErr
}
