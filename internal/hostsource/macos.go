package hostsource

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kenzietann/omamori/internal/event"
	"github.com/kenzietann/omamori/internal/intake"
)

// Fixed predicate: no part of an operator input or an event becomes a query.
// --info includes common SSH/login and authorization decisions that are not default-level records.
const macPredicate = `process IN {"sshd","sshd-session","sshd-auth","sudo","su","login","loginwindow","authd","opendirectoryd","securityd","syspolicyd","tccd"} OR type == lossEvent OR (process == "kernel" AND (eventMessage CONTAINS[c] "shutdown cause" OR eventMessage CONTAINS[c] "panic("))`

// Give logd a chance to persist its live buffers before reading a fixed time range.
const macSettle = 10 * time.Second
const macWindow = 5 * time.Minute
const macRecovery = 24 * time.Hour

// Narrowing a resumed query to one second bounds replay time and the map of
// same-event occurrence counters, including an anomalously busy single second.
const macMaxPerSecond = 32768

type macIdentity struct {
	Boot   string      `json:"bootUUID"`
	Mach   json.Number `json:"machTimestamp"`
	Trace  json.Number `json:"traceID"`
	Thread json.Number `json:"threadID"`
	PC     json.Number `json:"senderProgramCounter"`
}

func (a adapter) macos(ctx context.Context, p position, now time.Time) (Batch, error) {
	cutoff := now.Add(-macSettle).Unix()
	batch := Batch{}
	if p.Unix < now.Add(-macRecovery).Unix() || p.Unix > now.Unix() {
		if p.Unix > now.Unix() {
			p.Unix = now.Add(-startupLookback).Unix()
		} else {
			p.Unix = now.Add(-macRecovery).Unix()
		}
		batch.Gap = true
		p.After = ""
	}
	if p.Unix >= cutoff {
		batch.Checkpoint = p.encode()
		return batch, nil
	}
	start, end := p.Unix, min(cutoff, p.Unix+int64(macWindow/time.Second))
	date := func(s int64) string { return time.Unix(s, 0).UTC().Format("2006-01-02 15:04:05-0700") }
	args := []string{"show", "--style", "ndjson", "--info", "--loss", "--timezone", "UTC", "--start", date(start), "--end", date(end), "--predicate", macPredicate}
	// Stored time plus evidence ID orders ties independently of how logd emits
	// them. A previous-format anchor can safely replay its second through dedup.
	var anchorAt time.Time
	var anchorID string
	if p.After != "" {
		sub, id, ok := strings.Cut(p.After, ":")
		ns, err := strconv.Atoi(sub)
		if ok && err == nil && ns >= 0 && ns < 1e9 && len(id) == 64 {
			anchorAt, anchorID = time.Unix(start, int64(ns)).UTC(), id
		} else {
			p.After = ""
			batch.Gap = true
		}
	}
	anchorFound := anchorID == ""
	var second int64 = -1
	var instant time.Time
	count := 0
	var occurrences map[string]int
	var overflow, busy bool
	stderr, err := a.stream(ctx, a.bin, args, func(line []byte, oversized bool) (bool, error) {
		if oversized {
			if anchorFound {
				batch.Skipped++
			}
			return false, nil
		}
		if len(line) == 0 {
			return false, nil
		}
		var header struct {
			macIdentity
			Finished  json.RawMessage
			EventType string
		}
		if err := json.Unmarshal(line, &header); err != nil {
			if anchorFound {
				batch.Skipped++
			}
			return false, nil
		}
		if len(header.Finished) > 0 {
			return false, nil
		}
		if header.EventType == "lossEvent" {
			if anchorFound {
				batch.Gap = true
			}
			return false, nil
		}
		fields, at, ok := intake.NativeMacLine(string(line))
		if !ok {
			if anchorFound {
				batch.Skipped++
			}
			return false, nil
		}
		at = at.UTC()
		if at.Unix() < start || at.Unix() >= end {
			return false, nil
		}
		if !anchorFound && at.After(anchorAt) {
			return true, nil
		}
		if len(batch.Records) == batchLimit && at.After(batch.Records[batchLimit-1].Event.Time) {
			overflow = true
			return true, nil
		}
		if second != at.Unix() {
			second = at.Unix()
			count = 0
		}
		count++
		if count > macMaxPerSecond {
			busy = true
			return true, nil
		}
		if at.Before(anchorAt) {
			return false, nil
		}
		if !at.Equal(instant) {
			instant = at
			occurrences = map[string]int{}
		}
		// Native clock/trace coordinates can collide. Bind the stored observation
		// as well, so reordering different messages with identical coordinates
		// never exchanges their evidence IDs. Exact repetitions retain ordinals.
		identity, _ := json.Marshal(header.macIdentity)
		content, _ := json.Marshal(fields)
		base := string(identity) + "\x00" + at.Format(time.RFC3339Nano) + "\x00" + string(content)
		key := digest(base)
		ordinal := occurrences[key]
		occurrences[key]++
		id := digest("macos\x00" + key + "\x00" + strconv.Itoa(ordinal))
		if at.Equal(anchorAt) {
			if id == anchorID {
				anchorFound = true
			}
			if id <= anchorID {
				return false, nil
			}
		}
		fields[event.Collector] = "unified-log"
		ref := "unified:" + at.Format(time.RFC3339Nano) + ":" + id
		r := Record{ID: id, Event: event.Event{Time: at, Source: a.id, Ref: ref, Fields: fields}}
		// log show emits time-ordered entries but is free to reorder equal
		// timestamps. Keep only the next page, including the smallest IDs at
		// its final timestamp, instead of buffering an entire busy interval.
		idx, _ := slices.BinarySearchFunc(batch.Records, r, compareMacRecord)
		if len(batch.Records) == batchLimit {
			overflow = true
			if idx == batchLimit {
				return false, nil
			}
			batch.Records = batch.Records[:batchLimit-1]
		}
		batch.Records = slices.Insert(batch.Records, idx, r)
		return false, nil
	})
	if err != nil || denied(stderr) {
		return Batch{}, commandError(ctx, a.id, stderr, err)
	}
	if busy && !anchorFound {
		return Batch{Checkpoint: position{Version: 1, Source: a.id, Unix: second + 1}.encode(), More: true, Gap: true}, nil
	}
	if !anchorFound {
		return Batch{Checkpoint: position{Version: 1, Source: a.id, Unix: start}.encode(), More: true, Gap: true}, nil
	}
	switch {
	case overflow:
		last := batch.Records[len(batch.Records)-1]
		p.Unix, p.After = last.Event.Time.Unix(), strconv.Itoa(last.Event.Time.Nanosecond())+":"+last.ID
		batch.More = true
	case busy:
		p.Unix, p.After = second+1, ""
		batch.More, batch.Gap = true, true
	default:
		p.Unix, p.After = end, ""
		batch.More = end < cutoff
	}
	batch.Checkpoint = p.encode()
	return batch, nil
}

func compareMacRecord(a, b Record) int {
	if order := a.Event.Time.Compare(b.Event.Time); order != 0 {
		return order
	}
	return strings.Compare(a.ID, b.ID)
}
