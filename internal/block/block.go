// Package block keeps the list of blocked clients: who, why and until when. Every block ends by itself.
//
// The list is a file, and every change reads it, acts and writes it under a lock, so that "omamori unblock"
// works while the guard is running.
package block

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	longest    = 24 * time.Hour
	remembered = 7 * 24 * time.Hour // how long a past block makes the next one longer
)

// ErrFull means that the limit of blocks at one time is reached.
var ErrFull = errors.New("the limit of blocks at one time is reached")

// Target is what really refuses the client.
type Target interface {
	// Block returns an id that Unblock needs later. It may be empty.
	Block(ctx context.Context, client netip.Prefix) (string, error)
	Unblock(ctx context.Context, client netip.Prefix, id string) error
}

// Entry is one block. It stays in the file for a while after its end, as the record of a repeat offender.
type Entry struct {
	Client  netip.Prefix `json:"client"`
	Since   time.Time    `json:"since"`
	Until   time.Time    `json:"until"`
	Reasons []string     `json:"reasons"`
	ID      string       `json:"id,omitempty"`
	Strikes int          `json:"strikes"`
	Active  bool         `json:"active"`
}

type file struct {
	Traps    []string `json:"traps,omitempty"`
	Entries  []Entry  `json:"blocks,omitempty"`
	JudgeDay string   `json:"judge_day,omitempty"`
	Judged   int      `json:"judged,omitempty"`
}

// List is the file.
type List struct {
	Path   string
	Target Target
	Limit  int
}

// change runs one change under the lock. save can be called inside, to write before something that may fail.
func (list *List) change(act func(data *file, save func() error) error) error {
	if err := os.MkdirAll(filepath.Dir(list.Path), 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(list.Path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}

	var data file
	raw, err := os.ReadFile(list.Path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &data); err != nil {
			return fmt.Errorf("%s cannot be read: %w", list.Path, err)
		}
	}
	save := func() error { return writeFile(list.Path, data, 0o600) }

	return errors.Join(act(&data, save), save())
}

func writeFile(path string, data file, mode os.FileMode) error {
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}

	return replace(path, append(raw, '\n'), mode)
}

// replace writes a whole new file and puts it in the place of the old one, so that nobody reads half of it.
func replace(path string, content []byte, mode os.FileMode) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".omamori-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	_, err = temporary.Write(content)
	err = errors.Join(err, temporary.Chmod(mode), temporary.Sync(), temporary.Close())
	if err != nil {
		return err
	}

	return os.Rename(temporary.Name(), path)
}

// Block refuses a client for a while: duration the first time, twice as long each time it comes back.
func (list *List) Block(ctx context.Context, client netip.Prefix, reasons []string, now time.Time, duration time.Duration) (Entry, error) {
	var entry Entry
	err := list.change(func(data *file, save func() error) error {
		active, strikes := 0, 0
		for _, old := range data.Entries {
			if old.Active {
				active++
			}
			if old.Client == client {
				if old.Active {
					entry = old
					return nil
				}
				strikes = old.Strikes
			}
		}
		if active >= list.Limit {
			return ErrFull
		}
		for range strikes {
			duration = min(duration*2, longest)
		}
		data.Entries = slices.DeleteFunc(data.Entries, func(old Entry) bool { return old.Client == client })
		entry = Entry{Client: client, Since: now, Until: now.Add(duration), Reasons: reasons, Strikes: strikes + 1, Active: true}
		data.Entries = append(data.Entries, entry)
		last := len(data.Entries) - 1
		// Written first: if the program dies during the call, the block is still known and will be lifted.
		if err := save(); err != nil {
			return err
		}
		id, err := list.Target.Block(ctx, client)
		if err != nil {
			// The call may have worked in part, as when the answer got lost.
			_ = list.Target.Unblock(ctx, client, "")
			data.Entries = data.Entries[:last]
			return err
		}
		entry.ID, data.Entries[last].ID = id, id

		return nil
	})

	return entry, err
}

// Expire lifts the blocks whose time is over and returns them. One that cannot be lifted is tried again next time.
func (list *List) Expire(ctx context.Context, now time.Time) ([]Entry, error) {
	return list.lift(ctx, now, func(entry Entry) bool { return !now.Before(entry.Until) })
}

// Remove lifts the block of one client now.
func (list *List) Remove(ctx context.Context, client netip.Prefix, now time.Time) (bool, error) {
	lifted, err := list.lift(ctx, now, func(entry Entry) bool { return entry.Client == client })
	return len(lifted) > 0, err
}

// RemoveAll lifts every block now.
func (list *List) RemoveAll(ctx context.Context, now time.Time) (int, error) {
	lifted, err := list.lift(ctx, now, func(Entry) bool { return true })
	return len(lifted), err
}

func (list *List) lift(ctx context.Context, now time.Time, chosen func(Entry) bool) ([]Entry, error) {
	var lifted []Entry
	err := list.change(func(data *file, _ func() error) error {
		var failures []error
		for at := range data.Entries {
			entry := &data.Entries[at]
			if !entry.Active || !chosen(*entry) {
				continue
			}
			if err := list.Target.Unblock(ctx, entry.Client, entry.ID); err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", Name(entry.Client), err))
				continue
			}
			entry.Active, entry.ID = false, ""
			lifted = append(lifted, *entry)
		}
		data.Entries = slices.DeleteFunc(data.Entries, func(entry Entry) bool { return !entry.Active && now.Sub(entry.Until) > remembered })

		return errors.Join(failures...)
	})

	return lifted, err
}

// Active returns the blocks of this moment.
func (list *List) Active() ([]Entry, error) {
	var active []Entry
	err := list.change(func(data *file, _ func() error) error {
		for _, entry := range data.Entries {
			if entry.Active {
				active = append(active, entry)
			}
		}
		return nil
	})

	return active, err
}

// Traps returns the trap paths of this site. add is put to them first, when it is not empty.
func (list *List) Traps(add string) ([]string, error) {
	var traps []string
	err := list.change(func(data *file, _ func() error) error {
		if add != "" {
			data.Traps = append(data.Traps, add)
		}
		traps = slices.Clone(data.Traps)
		return nil
	})

	return traps, err
}

// TakeJudgement counts one call of the AI judge and is false when the limit of the day is used up. It is in the
// file, so that a program that restarts again and again does not spend more.
func (list *List) TakeJudgement(now time.Time, limit int) (bool, error) {
	taken := false
	err := list.change(func(data *file, _ func() error) error {
		if day := now.UTC().Format(time.DateOnly); data.JudgeDay != day {
			data.JudgeDay, data.Judged = day, 0
		}
		if data.Judged < limit {
			data.Judged++
			taken = true
		}
		return nil
	})

	return taken, err
}

// Name writes a client the way people do: one address without its /32.
func Name(client netip.Prefix) string {
	return strings.TrimSuffix(client.String(), "/32")
}
