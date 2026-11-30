package hostsiem

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/kenzietann/omamori/internal/hostmonitor"
	"github.com/kenzietann/omamori/internal/hostsource"
	"github.com/kenzietann/omamori/internal/store"
)

const (
	pollInterval  = 3 * time.Second
	retryInterval = 15 * time.Second
	heartbeat     = 30 * time.Second
)

// Collect keeps native collection and the independent AI monitor under the OS service manager.
// A slow or unavailable model never blocks intake or deterministic rules.
func Collect(ctx context.Context, cfg store.Config, host string, once bool, notify func(store.HostState)) error {
	if cfg.Driver != "sqlite" || cfg.DSN == "" || cfg.DSN == ":memory:" || host == "" {
		return errors.New("host collection requires a hostname and a local SQLite file")
	}
	source := hostsource.ID()
	profile, err := compileProfile(source, profileDocument{})
	if err != nil {
		return errors.New("native host detection supports Linux with systemd and macOS")
	}
	db, err := store.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()
	lock, err := os.OpenFile(cfg.DSN+".collector.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return errors.New("cannot open the collector lock beside the database")
	}
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("collector lock must be a regular file")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another collector holds the database lock; stop it before starting another")
	}
	id := store.HostRunID(host, source)
	state, err := db.HostState(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		state = store.HostState{RunID: id, Host: host, Source: source}
	} else if err != nil {
		return err
	}
	if !once {
		stopMonitor := hostmonitor.Start(ctx, db, id, cfg.DSN)
		defer stopMonitor()
	}
	var previous string
	var nextProbe time.Time
	var coverage hostsource.Status
	var retention retentionLoop
	var policyCheck time.Time
	var policyWarning, policyHash string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now().UTC()
		if now.After(nextProbe) {
			coverage = hostsource.Discover(ctx)
			nextProbe = now.Add(time.Minute)
		}
		if !now.Before(policyCheck) {
			profile, policyHash, policyWarning = refreshProfile(profile, policyHash, cfg.DSN, source)
			policyCheck = now.Add(15 * time.Second)
		}
		policy, policyErr := db.HostRetention(ctx, id)
		usage, storageErr := ReadStorageUsage(ctx, db, cfg.DSN)
		var retentionErr error
		if storageErr == nil && policyErr == nil && !once {
			usage, retentionErr = retention.maintain(ctx, db, cfg.DSN, &state, policy, usage, now)
		}
		delay := pollInterval
		var batch hostsource.Batch
		var readErr error
		switch {
		case coverage.State == "unavailable":
			readErr = errors.New(coverage.Detail)
		case storageErr != nil:
			readErr = errors.New("storage paused: cannot measure SQLite usage or free space")
		case usage.FreeBytes < minFreeBytes:
			readErr = errors.New("storage paused: less than 256 MiB is free on the filesystem")
		case usage.UsedBytes() >= StoreCapBytes:
			readErr = errors.New("storage paused: the SQLite store and WAL reached 4 GiB")
			switch {
			case policyErr != nil || retentionErr != nil:
				readErr = errors.New("storage paused: the 4 GiB cap is full and automatic retention needs attention")
			case policy.Enabled && retention.walPinned:
				readErr = errors.New("storage paused: waiting for a SQLite reader to release the WAL")
			case policy.Enabled && retention.outOfCandidates:
				readErr = errors.New("storage paused: the 4 GiB cap is full. Automatic retention found no older eligible events")
			case policy.Enabled:
				readErr = errors.New("storage paused: automatic retention is reclaiming space under the 4 GiB cap")
			}
		default:
			probe, cancel := context.WithTimeout(ctx, 45*time.Second)
			batch, readErr = hostsource.Read(probe, state.Cursor)
			cancel()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		next := state
		next.Updated = now
		next.RuleCount, next.RuleRevision = len(profile.Set.Rules()), profile.Revision
		if readErr != nil {
			next.State, next.Detail = "paused", readErr.Error()
			delay = retryInterval
			if policy.Enabled && usage.UsedBytes() >= StoreCapBytes && !retention.walPinned && !retention.outOfCandidates && retentionErr == nil && !once {
				delay = time.Second
			}
			if next.State != state.State || next.Detail != state.Detail || policy.Revision != state.Retention.Revision || now.Sub(state.Updated) >= heartbeat {
				state, err = db.CommitHost(ctx, next, nil, nil)
			}
		} else {
			next.State, next.Detail = coverage.State, coverage.Detail
			if policyWarning != "" {
				next.State = "limited"
				next.Detail += " Rule profile: " + policyWarning
			}
			if policyErr != nil || retentionErr != nil {
				next.State = "limited"
				next.Detail += " Automatic retention needs attention. See Storage & retention in Host SIEM."
			}
			if policy.Revision != state.Retention.Revision || len(batch.Records) > 0 || batch.Checkpoint != state.Cursor || batch.Gap || batch.Skipped > 0 || next.State != state.State || next.Detail != state.Detail || next.RuleRevision != state.RuleRevision || now.Sub(state.Updated) >= heartbeat {
				state, err = process(ctx, db, profile.Set, next, batch)
			}
			if batch.More {
				delay = 0
			}
		}
		if errors.Is(err, store.ErrConflict) {
			// Retention can commit while a poll evaluates its history.
			state, err = db.HostState(ctx, id)
			if err == nil {
				continue
			}
		}
		if err != nil {
			return err
		}
		if notify != nil && (previous != state.State || once) {
			notify(state)
			previous = state.State
		}
		if once {
			return readErr
		}
		if delay > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
	}
}

func Summary(s store.HostState) string {
	text := fmt.Sprintf("%s · %d events · %d alerts · %d skipped · %d duplicate records · %d source gaps · %d limited correlation windows", s.State, s.Events, s.Alerts, s.Skipped, s.Duplicates, s.Gaps, s.LimitedWindows)
	if !s.LastEvent.IsZero() {
		text += "\nLast event: " + s.LastEvent.UTC().Format(time.RFC3339)
	}
	if !s.Updated.IsZero() {
		text += "\nLast checkpoint/heartbeat: " + s.Updated.UTC().Format(time.RFC3339)
	}
	return text
}
