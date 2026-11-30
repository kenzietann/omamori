package hostsource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/event"
	"github.com/kenzietann/omamori/internal/intake"
)

type journalEntry struct {
	Cursor     string          `json:"__CURSOR"`
	Realtime   string          `json:"__REALTIME_TIMESTAMP"`
	Hostname   string          `json:"_HOSTNAME"`
	Comm       string          `json:"_COMM"`
	PID        string          `json:"_PID"`
	UID        string          `json:"_UID"`
	Unit       string          `json:"_SYSTEMD_UNIT"`
	Identifier json.RawMessage `json:"SYSLOG_IDENTIFIER"`
	Message    json.RawMessage `json:"MESSAGE"`
}

func journalText(v json.RawMessage) (string, bool) {
	if len(v) == 0 {
		return "", false
	}
	switch v[0] {
	case '"':
		var s string
		if json.Unmarshal(v, &s) == nil {
			return s, true
		}
	case '[':
		// A single binary field uses a byte array; repeated fields use an array
		// of values and must not be mistaken for an authenticated message.
		var b []byte
		if json.Unmarshal(v, &b) == nil {
			return strings.ToValidUTF8(string(b), " "), true
		}
	}
	return "", false
}
func validCursor(s string) bool {
	return len(s) > 0 && len(s) <= 2048 && !strings.ContainsAny(s, "\r\n\x00")
}
func (a adapter) journal(ctx context.Context, p position, now time.Time) (Batch, error) {
	args := []string{"--system", "--no-pager", "--output=json", "--show-cursor",
		"--output-fields=MESSAGE,_COMM,_PID,_UID,_HOSTNAME,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER"}
	after := p.After
	if after == "" {
		args = append(args, fmt.Sprintf("--since=@%d", p.Unix))
	} else {
		args = append(args, "--cursor="+after)
	}
	batch := Batch{}
	checked := after == ""
	lost := false
	seen := 0
	stderr, err := a.stream(ctx, a.bin, args, func(line []byte, oversized bool) (bool, error) {
		if oversized {
			batch.Skipped++
			return false, nil
		}
		s := string(line)
		if c, ok := strings.CutPrefix(s, "-- cursor: "); ok {
			if validCursor(c) {
				p.After = c
			}
			return false, nil
		}
		if len(line) == 0 || s == "-- No entries --" {
			return false, nil
		}
		var e journalEntry
		if json.Unmarshal(line, &e) != nil || !validCursor(e.Cursor) {
			batch.Skipped++
			return false, nil
		}
		if !checked {
			checked = true
			if e.Cursor != after {
				lost = true
				return true, nil
			}
			return false, nil
		}
		p.After = e.Cursor
		seen++
		micros, timeErr := strconv.ParseInt(e.Realtime, 10, 64)
		at := time.UnixMicro(micros).UTC()
		message, ok := journalText(e.Message)
		if timeErr == nil && at.Year() >= 1970 && at.Year() <= 2261 {
			p.Unix = at.Unix()
			if ok {
				program := e.Comm
				if program == "" {
					program, _ = journalText(e.Identifier)
				}
				fields := intake.NativeJournalFields(e.Hostname, program, e.PID, message)
				if e.Unit != "" {
					fields["unit"] = e.Unit
				}
				if e.UID != "" {
					fields["uid"] = e.UID
				}
				fields[event.Collector] = "journald"
				batch.Records = append(batch.Records, Record{ID: digest("journal\x00" + e.Cursor), Event: event.Event{Time: at, Source: a.id, Ref: "journal:" + e.Cursor, Fields: fields}})
			} else {
				batch.Skipped++
			}
		} else {
			batch.Skipped++
		}
		if seen >= batchLimit {
			batch.More = true
			return true, nil
		}
		return false, nil
	})
	if ctx.Err() != nil {
		return Batch{}, ctx.Err()
	}
	diagnostic := strings.ToLower(stderr)
	if after != "" && (lost || err == nil && !checked || err != nil && !denied(stderr) && strings.Contains(diagnostic, "cursor") && strings.Contains(diagnostic, "seek")) {
		// The journal was vacuumed or replaced. Retry from the last event's
		// clock and let record IDs de-duplicate the overlapping second.
		p.After = ""
		p.Unix = max(0, min(p.Unix, now.Unix())-1)
		return Batch{Gap: true, More: true, Checkpoint: p.encode()}, nil
	}
	if err != nil {
		return Batch{}, commandError(ctx, a.id, stderr, err)
	}
	if denied(stderr) {
		return Batch{}, errors.New(permissionHint(a.id))
	}
	if batch.Skipped > 0 && p.After == "" {
		return Batch{}, errors.New("journal records had no usable native cursor; checkpoint preserved")
	}
	batch.Checkpoint = p.encode()
	return batch, nil
}
