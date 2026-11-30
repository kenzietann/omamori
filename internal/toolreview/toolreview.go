// Package toolreview reads saved defensive tool reports and keeps selected observations.
package toolreview

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MaxBytes = 16 << 20
	maxRows  = 5000
	maxField = 2048
)

var (
	errFormat = errors.New("the export does not match the selected tool format")
	errLimit  = errors.New("the export exceeds the import limits (16 MiB, 5,000 rows or 2,048 bytes per retained field)")
)

type Row struct {
	Ref, Level, Title string
	Fields            map[string]string
}

type Report struct {
	Rows    []Row
	Summary string
	Partial bool
}

func Parse(ctx context.Context, kind string, data []byte) (Report, error) {
	return ParseAt(ctx, kind, data, time.Now(), time.Time{})
}

func ParseAt(ctx context.Context, kind string, data []byte, now, cutoff time.Time) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	if len(data) > MaxBytes {
		return Report{}, errLimit
	}
	if len(bytes.TrimSpace(data)) == 0 || !utf8.Valid(data) {
		return Report{}, errFormat
	}
	var r Report
	var err error
	switch kind {
	case "stix", "misp":
		err = r.indicatorFeed(ctx, kind, data, now, cutoff)
	case "nmap":
		err = r.nmap(ctx, data)
	case "trivy":
		err = r.trivy(ctx, data, nil)
	case "clamav":
		err = r.clamav(ctx, data)
	case "sandbox":
		err = r.sandbox(ctx, data)
	case "volatility":
		err = r.volatility(ctx, data)
	default:
		return Report{}, errFormat
	}
	if err != nil {
		return Report{}, err
	}
	return r, ctx.Err()
}

func (r *Report) add(row Row) error {
	if len(r.Rows) >= maxRows {
		return errLimit
	}
	for k, v := range row.Fields {
		if len(v) > maxField {
			return errLimit
		}
		if strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return errFormat
		}
		if v == "" {
			delete(row.Fields, k)
		}
	}
	r.Rows = append(r.Rows, row)
	return nil
}

// Decode one array element at a time. A report near the byte limit may contain
// millions of tiny objects; it must not allocate a slice for all of them.
func array(ctx context.Context, data []byte, visit func(int, json.RawMessage) error) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('[') {
		return errFormat
	}
	for i := 0; decoder.More(); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if i >= maxRows {
			return errLimit
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return errFormat
		}
		if err := visit(i, value); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil || len(bytes.TrimSpace(data[decoder.InputOffset():])) != 0 {
		return errFormat
	}
	return nil
}

func (r *Report) volatility(ctx context.Context, data []byte) error {
	err := array(ctx, data, func(i int, obj json.RawMessage) error {
		var p struct {
			PID, PPID                           *uint32
			ImageFileName, CreateTime, ExitTime string
			Children                            json.RawMessage `json:"__children"`
		}
		if json.Unmarshal(obj, &p) != nil || p.PID == nil || p.PPID == nil || strings.TrimSpace(p.ImageFileName) == "" {
			return errFormat
		}
		// pslist produces a flat grid. A tree belongs to a different plugin.
		if len(p.Children) > 0 && array(ctx, p.Children, func(int, json.RawMessage) error { return errFormat }) != nil {
			return errFormat
		}
		return r.add(Row{Ref: fmt.Sprintf("$[%d]", i), Fields: map[string]string{
			"pid": fmt.Sprint(*p.PID), "ppid": fmt.Sprint(*p.PPID), "process": p.ImageFileName,
			"created": p.CreateTime, "exited": p.ExitTime,
		}})
	})
	if err != nil {
		return err
	}
	r.Summary = fmt.Sprintf("%d process rows in the supplied windows.pslist result.", len(r.Rows))
	if len(r.Rows) == 0 {
		r.Partial = true
	}
	return nil
}
