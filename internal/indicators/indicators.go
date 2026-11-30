// Package indicators holds a list of things that are known to be bad: addresses, domains and file hashes
// (indicators of compromise). An event that names one of them is marked, whatever kind of log it came from.
package indicators

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/kenzietann/omamori/internal/event"
)

const (
	// Field is the indicator that an event names. TypeField is its kind, and WhereField is the field of the
	// event in which it was found.
	Field       = "indicator"
	TypeField   = "indicator_type"
	WhereField  = "indicator_where"
	SourceField = "indicator_source"
	ExpiryField = "indicator_expires"
	IDField     = "indicator_id"

	TypeIP     = "ip"
	TypeDomain = "domain"
	TypeSHA256 = "sha256"

	maxFileBytes  = 8 << 20
	maxIndicators = 200_000
	maxTextRunes  = 4096
)

var (
	ErrInvalid = errors.New("the indicator list is not valid")

	domainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	hashPattern   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	addressInText = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}`)
	nameInText    = regexp.MustCompile(`[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+`)

	// Where each kind is looked for. Text fields are searched for addresses and names inside them.
	addressFields = []string{event.SourceIP, event.DestIP}
	nameFields    = []string{"dns_query", "http_host", "tls_sni"}
	textFields    = []string{event.URL, event.Command, event.Referrer}
	hashFields    = []string{"sha256", "hash", "file_hash"}
)

type List struct {
	directional map[networkField]FeedItem
	networkBits map[int][]int
	feedItems   map[[2]string]FeedItem
	feedSummary string
	addresses   map[netip.Addr]bool
	domains     map[string]bool
	hashes      map[string]bool
	count       int
}

type networkField struct {
	network netip.Prefix
	field   string
}

type document struct {
	Indicators []struct {
		Type  string `yaml:"type"`
		Value string `yaml:"value"`
		Note  string `yaml:"note"`
	} `yaml:"indicators"`
}

func Load(path string) (*List, error) {
	return LoadAt(context.Background(), path, time.Now(), time.Time{})
}

func LoadAt(ctx context.Context, path string, now, cutoff time.Time) (*List, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %s cannot be read", ErrInvalid, filepath.Base(path))
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxFeedBytes {
		return nil, ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxFeedBytes+1))
	if err != nil || len(data) > MaxFeedBytes {
		return nil, fmt.Errorf("%w: %s cannot be read or is too big", ErrInvalid, filepath.Base(path))
	}

	var h struct {
		Type            string
		Event, Response json.RawMessage
	}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) && json.Unmarshal(data, &h) == nil && (h.Type == "bundle" || h.Event != nil || h.Response != nil) {
		kind := "misp"
		if h.Type == "bundle" {
			kind = "stix"
		}
		feed, err := ParseFeed(ctx, kind, data, cutoff)
		if err != nil {
			return nil, err
		}
		return feed.ListAt(now), nil
	}
	if len(data) > maxFileBytes {
		return nil, ErrInvalid
	}
	if !cutoff.IsZero() {
		return nil, errors.New("a local indicator expiry applies to MISP and STIX feeds")
	}
	return Parse(data)
}

func (f Feed) ListAt(now time.Time) *List {
	l := &List{addresses: map[netip.Addr]bool{}, domains: map[string]bool{}, hashes: map[string]bool{}, feedItems: map[[2]string]FeedItem{}, directional: map[networkField]FeedItem{}, networkBits: map[int][]int{}}
	for _, i := range f.Items {
		if i.State(now) != "active" {
			continue
		}
		switch i.Kind {
		case TypeIP:
			a, err := netip.ParseAddr(i.Value)
			if i.Direction == "" && err == nil {
				l.addresses[a] = true
			} else if i.Direction != "" {
				p := netip.PrefixFrom(a, a.BitLen())
				if err != nil {
					p, _ = netip.ParsePrefix(i.Value)
				}
				if !p.IsValid() {
					continue
				}
				l.directional[networkField{p, i.Direction}] = i
				family := p.Addr().BitLen()
				if !slices.Contains(l.networkBits[family], p.Bits()) {
					l.networkBits[family] = append(l.networkBits[family], p.Bits())
				}
			}
		case TypeDomain:
			l.domains[i.Value] = true
		case TypeSHA256:
			l.hashes[i.Value] = true
		}
		l.feedItems[[2]string{i.Kind, i.Value}] = i
	}
	for _, lengths := range l.networkBits {
		slices.Sort(lengths)
		slices.Reverse(lengths)
	}
	l.count = len(l.feedItems)
	_, inactive := f.Counts(now)
	l.feedSummary = fmt.Sprintf("%s indicators: %d active unique observables, %d inactive, %d unsupported, %d older or duplicate revisions.", strings.ToUpper(f.Kind), l.count, inactive, f.Unsupported, f.Superseded)
	return l
}
func (list *List) FeedSummary() string {
	if list == nil {
		return ""
	}
	return list.feedSummary
}

// Parse refuses a list with an entry that it cannot use. An indicator that is silently dropped is a thing
// that the user believes is watched for and is not.
func Parse(data []byte) (*List, error) {
	var parsed document
	decoder := yaml.NewDecoder(strings.NewReader(string(data)))
	decoder.KnownFields(true)
	if err := decoder.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("%w: it must be YAML with a list \"indicators\" of type and value", ErrInvalid)
	}
	if len(parsed.Indicators) == 0 || len(parsed.Indicators) > maxIndicators {
		return nil, fmt.Errorf("%w: it has no indicator, or too many", ErrInvalid)
	}

	list := &List{addresses: map[netip.Addr]bool{}, domains: map[string]bool{}, hashes: map[string]bool{}}
	for number, entry := range parsed.Indicators {
		value := strings.ToLower(strings.TrimSpace(entry.Value))
		switch entry.Type {
		case TypeIP:
			address, err := netip.ParseAddr(value)
			if err != nil || address.Zone() != "" {
				return nil, fmt.Errorf("%w: entry %d is not an address", ErrInvalid, number+1)
			}
			list.addresses[address.Unmap()] = true
		case TypeDomain:
			value = strings.TrimSuffix(value, ".")
			if len(value) > 253 || !domainPattern.MatchString(value) {
				return nil, fmt.Errorf("%w: entry %d is not a domain name", ErrInvalid, number+1)
			}
			list.domains[value] = true
		case TypeSHA256:
			if !hashPattern.MatchString(value) {
				return nil, fmt.Errorf("%w: entry %d is not a SHA-256 hash", ErrInvalid, number+1)
			}
			list.hashes[value] = true
		default:
			return nil, fmt.Errorf("%w: entry %d has a type that is not ip, domain or sha256", ErrInvalid, number+1)
		}
	}
	list.count = len(list.addresses) + len(list.domains) + len(list.hashes)

	return list, nil
}

func (list *List) Len() int {
	if list == nil {
		return 0
	}

	return list.count
}

// HasHash says whether a SHA-256 hash (in small or capital letters) is on the list.
func (list *List) HasHash(hash string) bool {
	return list != nil && list.hashes[strings.ToLower(hash)]
}

func (list *List) address(text string) (string, bool) {
	address, err := netip.ParseAddr(text)
	if err != nil {
		return "", false
	}
	address = address.Unmap()

	return address.String(), list.addresses[address]
}

// domain says whether a name is a listed domain or lies under one. It gives the listed domain.
func (list *List) domain(name string) (string, bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for {
		if list.domains[name] {
			return name, true
		}
		if list.feedItems != nil {
			return "", false
		}
		_, rest, found := strings.Cut(name, ".")
		if !found {
			return "", false
		}
		name = rest
	}
}

type match struct {
	value, kind, where string
	item               *FeedItem
}

// Do not interpret a numeric substring of a DNS name or longer token as an IP.
func standsAlone(text string, start, end int) bool {
	label := func(at int) bool {
		if at < 0 || at >= len(text) {
			return false
		}
		c := text[at]
		return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c == '_' || c == '-'
	}
	if label(start-1) || label(end) {
		return false
	}
	if start >= 2 && text[start-1] == '.' && label(start-2) {
		return false
	}

	return !(end+1 < len(text) && text[end] == '.' && label(end+1))
}

func (list *List) find(fields map[string]string) (match, bool) {
	for _, field := range addressFields {
		if len(list.directional) > 0 {
			ip, err := netip.ParseAddr(fields[field])
			if err == nil && ip.Zone() == "" {
				ip = ip.Unmap()
				for _, bits := range list.networkBits[ip.BitLen()] {
					if item, ok := list.directional[networkField{netip.PrefixFrom(ip, bits).Masked(), field}]; ok {
						return match{item.Value, TypeIP, field, &item}, true
					}
				}
			}
		}
		if value, found := list.address(fields[field]); found {
			return match{value, TypeIP, field, nil}, true
		}
	}
	for _, field := range nameFields {
		name := fields[field]
		if field == "http_host" && strings.ContainsRune(name, ':') {
			if host, port, err := net.SplitHostPort(name); err == nil {
				if _, err := strconv.ParseUint(port, 10, 16); err == nil {
					name = host
				}
			}
		}
		if value, found := list.domain(name); found {
			return match{value, TypeDomain, field, nil}, true
		}
	}
	for _, field := range hashFields {
		if value := strings.ToLower(fields[field]); list.hashes[value] {
			return match{value, TypeSHA256, field, nil}, true
		}
	}
	for _, field := range textFields {
		text := strings.ToLower(fields[field])
		if text == "" {
			continue
		}
		if runes := []rune(text); len(runes) > maxTextRunes {
			text = string(runes[:maxTextRunes])
		}
		for _, span := range addressInText.FindAllStringIndex(text, 64) {
			if !standsAlone(text, span[0], span[1]) {
				continue
			}
			if value, found := list.address(text[span[0]:span[1]]); found {
				return match{value, TypeIP, field, nil}, true
			}
		}
		for _, candidate := range nameInText.FindAllString(text, 64) {
			if value, found := list.domain(candidate); found {
				return match{value, TypeDomain, field, nil}, true
			}
		}
	}

	return match{}, false
}

// Enrich marks every event that names an indicator. A value that a log line brought under one of the three
// field names is removed first: only the list may say that something is known to be bad.
// An event that names several indicators is marked with the first one that is found.
func (list *List) Enrich(events []event.Event) {
	if list == nil {
		return
	}
	for _, current := range events {
		if current.Fields == nil {
			continue
		}
		delete(current.Fields, Field)
		delete(current.Fields, TypeField)
		delete(current.Fields, WhereField)
		delete(current.Fields, SourceField)
		delete(current.Fields, IDField)
		delete(current.Fields, ExpiryField)
		if found, matched := list.find(current.Fields); matched {
			current.Fields[Field], current.Fields[TypeField], current.Fields[WhereField] = found.value, found.kind, found.where
			item, ok := list.feedItems[[2]string{found.kind, found.value}]
			if found.item != nil {
				item, ok = *found.item, true
			}
			if ok {
				current.Fields[SourceField], current.Fields[IDField] = item.Source, item.ID
				if !item.Until.IsZero() {
					current.Fields[ExpiryField] = item.Until.UTC().Format(time.RFC3339Nano)
				}
			}
		}
	}
}
