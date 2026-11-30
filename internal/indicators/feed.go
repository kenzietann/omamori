package indicators

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const MaxFeedBytes = 16 << 20
const maxFeedObjects = 5000

var (
	errFeed      = errors.New("invalid indicator feed. Choose a STIX 2.1 bundle or a MISP event export")
	errFeedLimit = errors.New("indicator feed exceeds the 16 MiB or 5,000-object import limit")
	stixAtom     = regexp.MustCompile(`^\[\s*(ipv4-addr:value|ipv6-addr:value|domain-name:value|file:hashes\.'SHA-256')\s*=\s*'([a-zA-Z0-9.:_-]{1,253})'\s*\]$`)
)

type FeedItem struct {
	Kind, Value, Source, ID, Ref, Disabled, Direction string
	From, Until, SourceUntil, Modified                time.Time
}

func (i FeedItem) State(at time.Time) string {
	switch {
	case i.Disabled != "":
		return i.Disabled
	case !i.From.IsZero() && at.Before(i.From):
		return "pending"
	case !i.Until.IsZero() && !at.Before(i.Until):
		return "expired"
	default:
		return "active"
	}
}

type Feed struct {
	Kind                    string
	Items                   []FeedItem
	Unsupported, Superseded int
}

func (f Feed) Counts(at time.Time) (active, inactive int) {
	for _, i := range f.Items {
		if i.State(at) == "active" {
			active++
		} else {
			inactive++
		}
	}
	return
}

func validFeedText(s string) bool {
	return len(s) <= 512 && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
	}) < 0
}

func canonicalValue(kind, value string) (string, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch kind {
	case TypeIP:
		a, err := netip.ParseAddr(value)
		if err == nil && a.Zone() == "" {
			return a.Unmap().String(), true
		}
	case TypeDomain:
		value = strings.TrimSuffix(value, ".")
		if len(value) <= 253 && domainPattern.MatchString(value) {
			return value, true
		}
	case TypeSHA256:
		if hashPattern.MatchString(value) {
			return value, true
		}
	}
	return "", false
}

type feedReader struct {
	ctx   context.Context
	count int
}

func (p *feedReader) each(raw json.RawMessage, visit func(int, json.RawMessage) error) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('[') {
		return errFeed
	}
	for j := 0; d.More(); j++ {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		p.count++
		if p.count > maxFeedObjects {
			return errFeedLimit
		}
		var x json.RawMessage
		if err := d.Decode(&x); err != nil {
			return errFeed
		}
		if err := visit(j, x); err != nil {
			return err
		}
	}
	if _, err := d.Token(); err != nil {
		return errFeed
	}
	if d.Decode(new(json.RawMessage)) != io.EOF {
		return errFeed
	}
	return nil
}

// ParseFeed retains the latest revision of each observable in this supplied snapshot.
// Eligibility is evaluated at review time. A local cutoff can shorten source validity.
func ParseFeed(ctx context.Context, kind string, data []byte, cutoff time.Time) (Feed, error) {
	if err := ctx.Err(); err != nil {
		return Feed{}, err
	}
	if !utf8.Valid(data) {
		return Feed{}, errFeed
	}
	if len(data) > MaxFeedBytes {
		return Feed{}, errFeedLimit
	}
	var head struct {
		Type                               string
		Objects, Event, Response, Sighting json.RawMessage
	}
	if json.Unmarshal(data, &head) != nil {
		return Feed{}, errFeed
	}
	f := Feed{Kind: kind}
	p := feedReader{ctx: ctx}
	var err error
	switch kind {
	case "stix":
		if head.Type != "bundle" || len(head.Objects) == 0 {
			return Feed{}, errFeed
		}
		err = p.stix(&f, head.Objects)
	case "misp":
		switch {
		case len(head.Event) > 0:
			err = p.mispEvent(&f, head.Event, head.Sighting, "$.Event")
		case len(head.Response) > 0:
			err = p.each(head.Response, func(n int, obj json.RawMessage) error {
				var wrapper struct{ Event, Sighting json.RawMessage }
				if json.Unmarshal(obj, &wrapper) != nil || len(wrapper.Event) == 0 {
					return errFeed
				}
				return p.mispEvent(&f, wrapper.Event, wrapper.Sighting, fmt.Sprintf("$.response[%d].Event", n))
			})
		default:
			return Feed{}, errFeed
		}
	default:
		return Feed{}, errFeed
	}
	if err != nil {
		return Feed{}, err
	}
	if kind == "misp" {
		if err := f.currentMISP(); err != nil {
			return Feed{}, err
		}
	}
	for i := range f.Items {
		it := &f.Items[i]
		it.SourceUntil = it.Until
		it.Until = earliest(it.Until, cutoff.UTC())
	}
	return f, ctx.Err()
}

type stixIndicator struct {
	Type, ID, Name, Pattern string
	Version                 string    `json:"spec_version"`
	PatternType             string    `json:"pattern_type"`
	Creator                 string    `json:"created_by_ref"`
	From                    time.Time `json:"valid_from"`
	Until                   time.Time `json:"valid_until"`
	Modified                time.Time
	Revoked                 bool
}

func (p *feedReader) stix(f *Feed, raw json.RawMessage) error {
	type revision struct {
		obj   stixIndicator
		index int
	}
	latest := map[string]revision{}
	identities := map[string]string{}
	err := p.each(raw, func(n int, item json.RawMessage) error {
		var h struct{ Type, ID, Name string }
		if json.Unmarshal(item, &h) != nil || h.Type == "" || h.ID == "" || !validFeedText(h.ID) {
			return errFeed
		}
		if h.Type == "identity" && validFeedText(h.Name) {
			identities[h.ID] = h.Name
		}
		if h.Type != "indicator" {
			return nil
		}
		var s stixIndicator
		if json.Unmarshal(item, &s) != nil || s.ID == "" || !strings.HasPrefix(s.ID, "indicator--") || s.Modified.IsZero() || !validFeedText(s.Creator) {
			return errFeed
		}
		if old, ok := latest[s.ID]; ok {
			f.Superseded++
			if old.obj.Revoked && s.Modified.After(old.obj.Modified) || s.Revoked && old.obj.Modified.After(s.Modified) {
				return errors.New("a STIX indicator has a version after permanent revocation")
			}
			if old.obj.Modified.After(s.Modified) {
				return nil
			}
			if s.Modified.Equal(old.obj.Modified) && s != old.obj {
				return errors.New("conflicting STIX indicators have the same ID and modification time")
			}
		}
		latest[s.ID] = revision{s, n}
		return nil
	})
	if err != nil {
		return err
	}
	revs := make([]revision, 0, len(latest))
	for _, rev := range latest {
		revs = append(revs, rev)
	}
	slices.SortFunc(revs, func(a, b revision) int { return a.index - b.index })
	for _, rev := range revs {
		s := rev.obj
		if s.Version != "2.1" || s.PatternType != "stix" {
			f.Unsupported++
			continue
		}
		m := stixAtom.FindStringSubmatch(strings.TrimSpace(s.Pattern))
		if m == nil {
			f.Unsupported++
			continue
		}
		kind := map[string]string{"ipv4-addr:value": TypeIP, "ipv6-addr:value": TypeIP, "domain-name:value": TypeDomain, "file:hashes.'SHA-256'": TypeSHA256}[m[1]]
		value, ok := canonicalValue(kind, m[2])
		if !ok || s.From.IsZero() || !s.Until.IsZero() && !s.Until.After(s.From) {
			return errFeed
		}
		if kind == TypeIP {
			ip, _ := netip.ParseAddr(m[2])
			if (m[1] == "ipv4-addr:value") != ip.Is4() {
				return errFeed
			}
		}
		source := s.Creator
		if label := identities[s.Creator]; label != "" {
			source = label + " (" + s.Creator + ")"
		}
		if source == "" {
			source = "STIX bundle"
		}
		i := FeedItem{Kind: kind, Value: value, ID: s.ID, Source: source, Ref: fmt.Sprintf("$.objects[%d]", rev.index), From: s.From, Until: s.Until, Modified: s.Modified}
		if s.Revoked {
			i.Disabled = "revoked"
		}
		f.Items = append(f.Items, i)
	}
	return nil
}
