package nativereview

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
)

// MaxPopulation bounds both the queue horizon and signature counts in a request.
const MaxPopulation = 32768

// Signature joins the native source and stored SHA-256 value indexes of action,
// outcome, service, process and log level. It carries no original field text.
type Signature [32]byte

func IndexedSignature(source string, fieldHashes [5]string) Signature {
	return sha256.Sum256([]byte(source + "\x00" + strings.Join(fieldHashes[:], "\x00")))
}

var signatureFields = [5]string{"action", "outcome", "service", "process", "log_level"}

func EventSignature(source string, fields map[string]string) Signature {
	var hashes [5]string
	for i, k := range signatureFields {
		if v := fields[k]; v != "" {
			hashes[i] = hashText(v)
		}
	}
	return IndexedSignature(source, hashes)
}

func hashText(s string) string {
	d := sha256.Sum256([]byte(s))
	return hex.EncodeToString(d[:])
}

// Stratum contains only the bounded metadata needed to select a representative.
// Frequency always refers to the complete eligible population, including records
// that will never be hydrated or sent to a provider.
type Stratum struct {
	Observed        int64
	Signature       Signature
	Frequency       int
	Rule, Candidate bool
}

type span struct{ first, last int }

// Stratify reserves representatives across native signals, distinct low-frequency
// signatures and time. Both time and tie-breaking follow source ingestion order.
func Stratify(rows []Stratum, limit int) []int {
	if len(rows) == 0 || limit <= 0 {
		return nil
	}
	if len(rows) <= limit {
		all := make([]int, len(rows))
		for i := range all {
			all[i] = i
		}
		return all
	}
	used := make([]bool, len(rows))
	count := 0
	add := func(i int) {
		if !used[i] && count < limit {
			used[i] = true
			count++
		}
	}
	add(0)
	add(len(rows) - 1)

	// Group indexes, not full events. Keep the first and last eligible occurrence
	// of each class; a single noisy native candidate must not take every slot.
	all := make(map[Signature]span)
	signals := make(map[Signature]span)
	for i, r := range rows {
		if s, ok := all[r.Signature]; ok {
			s.last = i
			all[r.Signature] = s
		} else {
			all[r.Signature] = span{i, i}
		}
		if r.Rule || r.Candidate {
			s, ok := signals[r.Signature]
			if !ok || r.Rule && !rows[s.first].Rule {
				s = span{i, i}
			} else if r.Rule == rows[s.first].Rule {
				s.last = i
			}
			signals[r.Signature] = s
		}
	}

	rank := func(groups map[Signature]span) []span {
		ordered := make([]span, 0, len(groups))
		for _, s := range groups {
			ordered = append(ordered, s)
		}
		slices.SortFunc(ordered, func(a, b span) int {
			x, y := rows[a.first], rows[b.first]
			if order := cmp.Compare(x.Frequency, y.Frequency); order != 0 {
				return order
			}
			return cmp.Compare(a.first, b.first)
		})
		return ordered
	}
	// On overflow, distribute an equal-frequency tier across the entire time
	// span instead of favoring the beginning or end of a busy window.
	pickGroups := func(groups []span, target int) {
		for at := 0; at < len(groups) && count < target; {
			freq := rows[groups[at].first].Frequency
			end := at + 1
			for end < len(groups) && rows[groups[end].first].Frequency == freq {
				end++
			}
			tier := groups[at:end]
			choices := min(len(tier), target-count)
			for j := 0; j < choices; j++ {
				add(tier[j*(len(tier)-1)/max(1, choices-1)].first)
			}
			at = end
		}
		for _, s := range groups {
			if count >= target {
				break
			}
			add(s.last)
		}
	}
	rankedSignals := rank(signals)
	// Actual native rule hits get first consideration within the signal quota.
	slices.SortStableFunc(rankedSignals, func(a, b span) int {
		if rows[a.first].Rule == rows[b.first].Rule {
			return 0
		}
		if rows[a.first].Rule {
			return -1
		}
		return 1
	})
	signalCap := min(limit, count+max(1, limit/4))
	ruleEnd := 0
	for ruleEnd < len(rankedSignals) && rows[rankedSignals[ruleEnd].first].Rule {
		ruleEnd++
	}
	pickGroups(rankedSignals[:ruleEnd], signalCap)
	pickGroups(rankedSignals[ruleEnd:], signalCap)

	pickGroups(rank(all), min(limit, count+max(1, limit/2)))
	// Include both sparse and dense parts of the observation-time range. If
	// the native clock moved backwards, positional spreading remains usable.
	chronological := slices.IsSortedFunc(rows, func(x, y Stratum) int { return cmp.Compare(x.Observed, y.Observed) })
	if first, last := rows[0].Observed, rows[len(rows)-1].Observed; chronological && first > 0 && last > first {
		slots := min(limit-count, max(1, limit/8))
		delta := last - first
		for j := 1; j <= slots; j++ {
			steps := int64(slots + 1)
			n := int64(j)
			at := first + delta/steps*n + delta%steps*n/steps
			i, _ := slices.BinarySearchFunc(rows, at, func(x Stratum, y int64) int { return cmp.Compare(x.Observed, y) })
			add(i)
		}
	}
	if remaining := limit - count; remaining > 0 {
		// Sample evenly from still-unselected positions without biased tail fill.
		unused := len(rows) - count
		seen, placed := 0, 0
		for i := range rows {
			if used[i] {
				continue
			}
			if placed < remaining && seen == placed*(unused-1)/max(1, remaining-1) {
				add(i)
				placed++
			}
			seen++
		}
	}
	out := make([]int, 0, count)
	for i, chosen := range used {
		if chosen {
			out = append(out, i)
		}
	}
	return out
}
