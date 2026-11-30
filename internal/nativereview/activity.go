package nativereview

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ActivitySketch is local checkpoint metadata. Its only keys are SHA-256
// digests scoped to the native run. No actor, command or message is persisted here.
const ActivityVersion = 1
const MaxActivityPatterns = 256
const AuditPeriod = 30 * time.Minute
const PatternLifetime = 7 * 24 * time.Hour

type ActivitySketch struct {
	Version   int                        `json:"version,omitempty"`
	Cursor    int64                      `json:"cursor,omitempty"`
	LastAudit time.Time                  `json:"last_audit,omitempty"`
	Patterns  map[string]ActivityPattern `json:"patterns,omitempty"`
}
type ActivityPattern struct {
	Ordinal    int64 `json:"last_ordinal"`
	SeenAt     int64 `json:"seen_at"`
	ReviewedAt int64 `json:"reviewed_at,omitempty"`
	FlaggedAt  int64 `json:"flagged_at,omitempty"`
	// Basis points of the eligible population with the same coarse signature.
	Share int `json:"share_bps,omitempty"`
}

func (s ActivitySketch) Clone() ActivitySketch {
	out := s
	out.Patterns = make(map[string]ActivityPattern, len(s.Patterns))
	for k, p := range s.Patterns {
		out.Patterns[k] = p
	}
	return out
}
func (s ActivitySketch) ValidFor(cursor int64, now time.Time) bool {
	if s.Version != ActivityVersion || s.Cursor != cursor || len(s.Patterns) > MaxActivityPatterns || s.LastAudit.After(now) {
		return false
	}
	for key, p := range s.Patterns {
		if len(key) != sha256.Size*2 || p.Ordinal < 0 || p.Ordinal > cursor || p.Share < 0 || p.Share > 10000 || p.SeenAt <= 0 || p.ReviewedAt < 0 || p.FlaggedAt < 0 {
			return false
		}
		if _, err := hex.DecodeString(key); err != nil {
			return false
		}
	}
	return true
}

// Trim retains recent model-assessed patterns and positive evidence before
// unreviewed observations. New unreviewed shapes remain eligible if evicted.
func (s *ActivitySketch) Trim(now time.Time) {
	cutoff := now.Add(-PatternLifetime).Unix()
	for k, p := range s.Patterns {
		if p.SeenAt < cutoff {
			delete(s.Patterns, k)
		}
	}
	if len(s.Patterns) <= MaxActivityPatterns {
		return
	}
	keys := make([]string, 0, len(s.Patterns))
	for k := range s.Patterns {
		keys = append(keys, k)
	}
	hot := now.Add(-24 * time.Hour).Unix()
	slices.SortFunc(keys, func(a, b string) int {
		x, y := s.Patterns[a], s.Patterns[b]
		if (x.FlaggedAt > hot) != (y.FlaggedAt > hot) {
			if x.FlaggedAt > hot {
				return -1
			}
			return 1
		}
		if (x.ReviewedAt != 0) != (y.ReviewedAt != 0) {
			if x.ReviewedAt != 0 {
				return -1
			}
			return 1
		}
		if x.Ordinal != y.Ordinal {
			if x.Ordinal > y.Ordinal {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	for _, key := range keys[MaxActivityPatterns:] {
		delete(s.Patterns, key)
	}
}

// IndexedBehavior adds only fixed digests from the existing event-field index.
// Its finer strata preserve rare commands/actors inside a common process before
// documents are hydrated; coarse counts for the model are kept separately.
func IndexedBehavior(coarse Signature, details [6]string) Signature {
	h := sha256.New()
	h.Write(coarse[:])
	for _, d := range details {
		h.Write([]byte{0})
		h.Write([]byte(d))
	}
	var out Signature
	h.Sum(out[:0])
	return out
}

var activityFields = []string{"service", "process", "action", "outcome", "log_level", "subsystem", "log_category", "user", "target_user", "command", "parent_process", "uid", "program", "unit", "file", "sha256", "src_ip", "dst_ip", "dst_port", "protocol", "auth_method", "cause"}

// ActivityKey uses exact structured actors, commands, paths and endpoints.
// For unstructured messages keep their textual shape; changing a PID, timestamp,
// address-like pointer or counter on every line does not continuously mint model work.
func ActivityKey(run, source string, fields map[string]string) string {
	h := sha256.New()
	write := func(v string) { h.Write([]byte(strconv.Itoa(len(v)))); h.Write([]byte{':'}); h.Write([]byte(v)) }
	write("native-activity-v1")
	write(run)
	write(source)
	for _, k := range activityFields {
		write(fields[k])
	}
	if fields["action"] == "" && fields["command"] == "" && fields["file"] == "" {
		write(messageShape(fields["message"]))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func messageShape(value string) string {
	if len(value) > 2048 {
		value = value[:2048]
	}
	var out strings.Builder
	for _, raw := range strings.Fields(value) {
		if out.Len() > 640 {
			break
		}
		s := strings.ToLower(raw)
		stripped := strings.Trim(s, "()[]{}<>,;\"")
		if ip, err := netip.ParseAddr(stripped); err == nil {
			out.WriteString(ip.String())
			out.WriteByte(' ')
			continue
		}
		key, part, isValue := strings.Cut(stripped, "=")
		if !isValue {
			part = stripped
		}
		token := strings.TrimPrefix(part, "0x")
		if len(token) >= 8 && strings.IndexFunc(token, func(r rune) bool { return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r == '-') }) < 0 {
			if isValue {
				out.WriteString(key)
				out.WriteByte('=')
			}
			out.WriteByte('#')
			out.WriteByte(' ')
			continue
		}
		digits := false
		for _, r := range s {
			if unicode.IsDigit(r) {
				if !digits {
					out.WriteByte('#')
				}
				digits = true
				continue
			}
			digits = false
			out.WriteRune(r)
		}
		out.WriteByte(' ')
	}
	return out.String()
}
