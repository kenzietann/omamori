// Package sensorwatch follows one operator-selected local JSONL sensor export.
package sensorwatch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kenzietann/omamori/internal/event"
	"github.com/kenzietann/omamori/internal/intake"
	"github.com/kenzietann/omamori/internal/runstore"
	"github.com/kenzietann/omamori/internal/store"
)

const (
	chunkSize  = 256 << 10
	maxLine    = 64 << 10
	batchLines = 64
)

type Status struct {
	State  string
	Cursor store.WatchCursor
}

func ValidSource(name, format string) bool {
	return fs.ValidPath(name) && name != "." && !strings.ContainsRune(name, 0) && (format == intake.FormatSuricata || format == intake.FormatWazuh)
}

type follower struct {
	db                        *store.DB
	root                      *os.Root
	name, format, key, sensor string
	pos                       store.WatchCursor
	file                      *os.File
	buffer                    []byte
}

func Follow(ctx context.Context, db *store.DB, directory, name, format, sensor string, notify func(Status)) error {
	if sensor == "" || len(sensor) > 128 {
		return errors.New("enter a sensor name of at most 128 bytes")
	}
	if !ValidSource(name, format) {
		return errors.New("choose a relative sensor file and a supported format")
	}
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return err
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(resolved)
	if err != nil {
		return err
	}
	defer root.Close()
	w := follower{root: root, db: db, name: name, format: format, sensor: sensor, key: fmt.Sprintf("%x", sha256.Sum256([]byte(sensor+"\x00"+resolved+"\x00"+name+"\x00"+format))), buffer: make([]byte, chunkSize)}
	defer func() {
		if w.file != nil {
			w.file.Close()
		}
	}()
	w.pos, err = db.WatchPosition(ctx, w.key)
	if err != nil {
		return err
	}
	last := Status{}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		more, state, err := w.poll(ctx)
		if err != nil {
			return err
		}
		status := Status{State: state, Cursor: w.pos}
		if notify != nil && status != last {
			notify(status)
			last = status
		}
		if !more {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
}

func identity(info os.FileInfo) string {
	st := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%x-%x", st.Dev, st.Ino)
}

func (w *follower) open(name string) (*os.File, error) {
	f, err := w.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("sensor input must be a regular file")
	}
	return f, nil
}

// A restarted watcher can finish the previous inode if a renamed sibling still holds it.
func (w *follower) rotated(ctx context.Context) (*os.File, error) {
	dir, err := w.root.Open(filepath.Dir(w.name))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	for inspected := 0; inspected < 4096; inspected += 128 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, err := dir.ReadDir(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() || entry.Name() == filepath.Base(w.name) {
				continue
			}
			info, e := entry.Info()
			if e != nil || identity(info) != w.pos.File {
				continue
			}
			f, e := w.open(filepath.Join(filepath.Dir(w.name), entry.Name()))
			if e != nil {
				continue
			}
			if fi, e := f.Stat(); e == nil && identity(fi) == w.pos.File {
				return f, nil
			}
			f.Close()
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return nil, nil
}

func (w *follower) commit(ctx context.Context, c store.WatchCursor, input store.RunInput) error {
	next, err := w.db.CommitWatch(ctx, w.key, c, input)
	if err == nil {
		w.pos = next
	}
	if errors.Is(err, store.ErrConflict) {
		return errors.New("another watcher advanced this source; resume to load its checkpoint")
	}
	return err
}

func (w *follower) startFile(ctx context.Context, f *os.File, id string, c store.WatchCursor) error {
	if c.File != "" {
		c.Rotations++
	}
	c.File, c.Generation, c.Offset, c.Line, c.Anchor, c.Discarding = id, 0, 0, 0, "", false
	if err := w.commit(ctx, c, store.RunInput{}); err != nil {
		f.Close()
		return err
	}
	if w.file != nil {
		w.file.Close()
	}
	w.file = f
	return nil
}

func anchorBytes(f *os.File, end int64) ([]byte, error) {
	if end == 0 {
		return nil, nil
	}
	size := min(end, 128)
	var data [128]byte
	_, err := f.ReadAt(data[:size], end-size)
	if err != nil {
		return nil, err
	}
	return data[:size], nil
}

func (w *follower) restoreFile(ctx context.Context) (bool, string, error) {
	current, openErr := w.open(w.name)
	if openErr != nil && !errors.Is(openErr, os.ErrNotExist) {
		return false, "", openErr
	}
	id := ""
	if current != nil {
		info, e := current.Stat()
		if e != nil {
			current.Close()
			return false, "", e
		}
		id = identity(info)
	}
	if w.pos.File != "" && id != w.pos.File {
		previous, err := w.rotated(ctx)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			if current != nil {
				current.Close()
			}
			return false, "", err
		}
		if previous != nil {
			if current != nil {
				current.Close()
			}
			w.file = previous
		}
	}
	if w.file == nil {
		if current == nil {
			return false, "Waiting for the sensor file", nil
		}
		if id != w.pos.File {
			c := w.pos
			if c.File != "" {
				c.Gaps++
			}
			return true, "Opening sensor file", w.startFile(ctx, current, id, c)
		}
		w.file = current
	}
	return true, "Resuming checkpoint", nil
}

func (w *follower) poll(ctx context.Context) (bool, string, error) {
	if w.file == nil {
		return w.restoreFile(ctx)
	}

	c := w.pos
	prior, err := anchorBytes(w.file, c.Offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, "", err
	}
	if errors.Is(err, io.EOF) || c.Offset > 0 && fmt.Sprintf("%x", sha256.Sum256(prior)) != c.Anchor {
		c.Generation++
		c.Rotations++
		c.Gaps++
		c.Offset, c.Line, c.Anchor, c.Discarding = 0, 0, "", false
		return true, "Truncation detected; restarting at byte zero", w.commit(ctx, c, store.RunInput{})
	}
	n, err := w.file.ReadAt(w.buffer, c.Offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, "", err
	}
	input := store.RunInput{Mode: "sensor-watch", Made: time.Now().UTC(), Label: w.format + " · " + filepath.Base(w.name)}
	data := w.buffer[:n]
	for count := 0; len(data) > 0 && count < batchLines; count++ {
		if err := ctx.Err(); err != nil {
			return false, "", err
		}
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			if c.Discarding || len(data) > maxLine {
				if !c.Discarding {
					c.Skipped++
				}
				c.Discarding = true
				c.Offset += int64(len(data))
			}
			break
		}
		line := bytes.TrimSuffix(data[:end], []byte{'\r'})
		c.Line++
		switch {
		case c.Discarding:
			c.Discarding = false
		case len(line) > maxLine:
			c.Skipped++
		default:
			parsed, ok := intake.SensorLine(w.format, fmt.Sprintf("%s:%d", w.name, c.Line), string(line))
			if !ok {
				c.Skipped++
				break
			}
			parsed.Fields["sensor"] = w.sensor
			hash := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s/%d/%d/%x", c.File, c.Generation, c.Offset, sha256.Sum256(line)))))
			e := runstore.SensorEvent(hash, parsed)
			input.Events = append(input.Events, e)
			if alert, ok := sensorAlert(e); ok {
				input.Alerts = append(input.Alerts, alert)
			}
		}
		c.Offset += int64(end + 1)
		data = data[end+1:]
	}
	if c.Offset != w.pos.Offset {
		// Anchor the bytes actually read. A truncate/regrow during this batch is detected on the next poll.
		consumed := c.Offset - w.pos.Offset
		if consumed >= 128 {
			c.Anchor = fmt.Sprintf("%x", sha256.Sum256(w.buffer[consumed-128:consumed]))
		} else {
			window := append(prior, w.buffer[:consumed]...)
			c.Anchor = fmt.Sprintf("%x", sha256.Sum256(window[max(0, len(window)-128):]))
		}
		return true, "Reading sensor records", w.commit(ctx, c, input)
	}
	return w.checkRotation(ctx, n > 0 || c.Discarding)
}

func (w *follower) checkRotation(ctx context.Context, unfinished bool) (bool, string, error) {
	c := w.pos
	current, err := w.open(w.name)
	if errors.Is(err, os.ErrNotExist) {
		return false, "Waiting for the sensor path to reappear", nil
	}
	if err != nil {
		return false, "", err
	}
	info, err := current.Stat()
	if err != nil {
		current.Close()
		return false, "", err
	}
	if id := identity(info); id != c.File {
		if unfinished {
			c.Gaps++
			if !c.Discarding {
				c.Skipped++
			}
		}
		// A numbered logrotate sequence is drained in order, including after downtime.
		sibling, e := w.rotated(ctx)
		if e != nil {
			current.Close()
			return false, "", e
		}
		if sibling != nil {
			suffix, numbered := strings.CutPrefix(filepath.Base(sibling.Name()), filepath.Base(w.name)+".")
			sibling.Close()
			if index, e := strconv.Atoi(suffix); numbered && e == nil && index > 1 {
				next, e := w.open(w.name + "." + strconv.Itoa(index-1))
				if e == nil {
					fi, e := next.Stat()
					if e != nil {
						next.Close()
						current.Close()
						return false, "", e
					}
					if identity(fi) != c.File {
						current.Close()
						current = next
						id = identity(fi)
					} else {
						next.Close()
						c.Gaps++
					}
				} else if errors.Is(e, os.ErrNotExist) {
					c.Gaps++
				} else {
					current.Close()
					return false, "", e
				}
			}
		}
		return true, "Following rotated sensor file", w.startFile(ctx, current, id, c)
	}
	current.Close()
	if unfinished {
		return false, "Waiting for the end of a record", nil
	}
	return false, "Watching for new records", nil
}

func sensorAlert(e store.Event) (store.Alert, bool) {
	f := e.Fields
	var rule, level string
	switch e.Source {
	case intake.FormatSuricata:
		if f[event.Service] != "alert" {
			return store.Alert{}, false
		}
		rule = "suricata_" + f["signature_id"]
		level = map[string]string{"1": "high", "2": "medium", "3": "low"}[f["rule_severity"]]
	case intake.FormatWazuh:
		rule = "wazuh_" + f["wazuh_rule_id"]
		n, _ := strconv.Atoi(f["wazuh_level"])
		switch {
		case n >= 12:
			level = "critical"
		case n >= 9:
			level = "high"
		case n >= 5:
			level = "medium"
		case n >= 1:
			level = "low"
		}
	default:
		return store.Alert{}, false
	}
	if level == "" {
		level = "informational"
	}
	if strings.HasSuffix(rule, "_") {
		rule += "alert"
	}
	title := f[event.Signature]
	if title == "" {
		title = "Sensor alert"
	}
	group := map[string]string{}
	for _, name := range []string{"sensor", event.SourceIP, event.DestIP, event.Host, "signature_id", "wazuh_rule_id"} {
		if f[name] != "" {
			group[name] = f[name]
		}
	}
	return store.Alert{ID: "a_" + e.ID, Rule: rule, Title: title, Level: level, Time: e.Time, First: e.Time, Last: e.Time, Count: 1, Group: group, EventIDs: []string{e.ID}}, true
}
