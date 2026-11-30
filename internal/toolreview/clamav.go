package toolreview

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"
)

func (r *Report) clamav(ctx context.Context, data []byte) error {
	var summary, recognized, summaryEnd bool
	infected, scanned, errorsSeen, declaredErrors := -1, -1, 0, 0
	matches := map[string]bool{}
	for line := 1; len(data) > 0; line++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, rest, _ := bytes.Cut(data, []byte{'\n'})
		data = rest
		if len(raw) > 64<<10 {
			return errLimit
		}
		s := strings.TrimSpace(string(raw))
		if s == "" {
			continue
		}
		if !summary && strings.Trim(s, "-") == "" {
			// clamscan --log starts its saved output with a line of dashes.
			continue
		}
		if strings.Trim(s, "- ") == "SCAN SUMMARY" {
			if summary {
				return errFormat
			}
			summary = true
			continue
		}
		if summary {
			key, value, ok := strings.Cut(s, ":")
			if !ok {
				r.Partial = true
				continue
			}
			switch key {
			case "Infected files", "Scanned files", "Total errors":
				n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 32)
				if err != nil || n < 0 {
					return errFormat
				}
				switch key {
				case "Infected files":
					if infected != -1 {
						return errFormat
					}
					infected = int(n)
					recognized = true
				case "Scanned files":
					scanned = int(n)
				case "Total errors":
					declaredErrors = int(n)
				}
			case "Time", "End Date":
				summaryEnd = summaryEnd || strings.TrimSpace(value) != ""
			case "Known viruses", "Engine version", "Scanned directories", "Data scanned", "Data read", "Start Date":
			default:
				r.Partial = true
			}
			continue
		}
		upper := strings.ToUpper(s)
		if strings.HasPrefix(upper, "WARNING:") || strings.HasPrefix(upper, "ERROR:") || strings.HasPrefix(upper, "LIBCLAMAV WARNING:") || strings.HasPrefix(upper, "LIBCLAMAV ERROR:") {
			recognized = true
			r.Partial = true
			errorsSeen++
			continue
		}
		at := strings.LastIndex(s, ": ")
		if at < 1 {
			r.Partial = true
			continue
		}
		file, verdict := s[:at], s[at+2:]
		row := Row{Ref: fmt.Sprintf("line %d", line), Fields: map[string]string{"file": file}}
		switch {
		case verdict == "OK":
			row.Fields["result"] = "OK"
		case strings.HasSuffix(verdict, " FOUND"):
			signature := strings.TrimSuffix(verdict, " FOUND")
			if strings.TrimSpace(signature) == "" {
				return errFormat
			}
			row.Fields["result"], row.Fields["signature"] = "FOUND", signature
			row.Title, row.Level = "ClamAV reported a signature match", "informational"
			matches[file] = true
		case verdict == "ERROR" || strings.HasSuffix(verdict, " ERROR"):
			errorsSeen++
			r.Partial = true
			row.Fields["result"] = "ERROR"
		default:
			r.Partial = true
			continue
		}
		recognized = true
		if err := r.add(row); err != nil {
			return err
		}
	}
	if !recognized {
		return errFormat
	}
	// The scanner prints error counts after "Infected files" and before its timing footer.
	if !summaryEnd || infected < 0 || scanned == 0 || infected != len(matches) || declaredErrors > 0 {
		r.Partial = true
	}
	r.Summary = fmt.Sprintf("%d reported files with signature matches. %d file result lines. %d error or warning records.", len(matches), len(r.Rows), max(errorsSeen, declaredErrors))
	return nil
}
