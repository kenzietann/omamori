package indicators

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

func mispBool(raw json.RawMessage) (bool, error) {
	switch string(raw) {
	case "true", "1", `"1"`, `"true"`:
		return true, nil
	case "", "false", "0", `"0"`, `"false"`:
		return false, nil
	default:
		return false, errFeed
	}
}

func mispEpoch(raw json.RawMessage) (time.Time, error) {
	epoch, err := strconv.ParseInt(strings.Trim(string(raw), "\""), 10, 64)
	if err != nil || epoch < 0 || epoch > 253402300799 {
		return time.Time{}, errFeed
	}
	return time.Unix(epoch, 0).UTC(), nil
}

// An expiration sighting (type 2) explicitly ends an attribute's validity.
// A type 0/1/3 sighting or last_seen timestamp is an observation, not an expiry.
func (p *feedReader) expirations(raw json.RawMessage, visit func(string, string, time.Time) error) error {
	if len(raw) == 0 {
		return nil
	}
	return p.each(raw, func(_ int, value json.RawMessage) error {
		var s struct {
			Type json.RawMessage
			Date json.RawMessage `json:"date_sighting"`
			ID   json.Number     `json:"attribute_id"`
			UUID string          `json:"attribute_uuid"`
		}
		if json.Unmarshal(value, &s) != nil {
			return errFeed
		}
		if string(s.Type) != "2" && string(s.Type) != "\"2\"" {
			return nil
		}
		expiry, err := mispEpoch(s.Date)
		if err != nil {
			return err
		}
		return visit(string(s.ID), s.UUID, expiry)
	})
}

func earliest(old, next time.Time) time.Time {
	if old.IsZero() || !next.IsZero() && next.Before(old) {
		return next
	}
	return old
}

func (p *feedReader) mispEvent(f *Feed, raw, extraSightings json.RawMessage, ref string) error {
	var e struct {
		UUID                        string
		Orgc                        struct{ Name string }
		Attribute, Object, Sighting json.RawMessage
	}
	if json.Unmarshal(raw, &e) != nil || e.UUID == "" || !validFeedText(e.UUID) || !validFeedText(e.Orgc.Name) {
		return errFeed
	}
	source := "MISP event " + e.UUID
	if e.Orgc.Name != "" {
		source = e.Orgc.Name + " · " + source
	}
	expiries := map[string]time.Time{}
	for _, sightings := range []json.RawMessage{e.Sighting, extraSightings} {
		if err := p.expirations(sightings, func(id, uuid string, at time.Time) error {
			if id == "" && uuid == "" {
				return errFeed
			}
			if id != "" {
				expiries["id:"+id] = earliest(expiries["id:"+id], at)
			}
			if uuid != "" {
				expiries["uuid:"+uuid] = earliest(expiries["uuid:"+uuid], at)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	readAttrs := func(attrs json.RawMessage, path string) error {
		if len(attrs) == 0 {
			return nil
		}
		return p.each(attrs, func(n int, obj json.RawMessage) error {
			var a struct {
				UUID, Type, Value  string
				ID                 json.Number
				Sighting           json.RawMessage
				ToIDS              json.RawMessage `json:"to_ids"`
				Deleted, Timestamp json.RawMessage
			}
			if json.Unmarshal(obj, &a) != nil || !validFeedText(a.UUID) || a.Type == "" {
				return errFeed
			}
			attrRef := fmt.Sprintf("%s[%d]", path, n)
			deleted, err := mispBool(a.Deleted)
			if err != nil {
				return err
			}
			ids, err := mispBool(a.ToIDS)
			if err != nil {
				return err
			}
			var modified time.Time
			if len(a.Timestamp) > 0 {
				modified, err = mispEpoch(a.Timestamp)
				if err != nil {
					return err
				}
			}
			id := a.UUID
			if id == "" {
				id = e.UUID + " " + attrRef
			}
			row := FeedItem{Source: source, ID: id, Ref: attrRef, Modified: modified}
			row.Until = earliest(expiries["id:"+string(a.ID)], expiries["uuid:"+a.UUID])
			if err := p.expirations(a.Sighting, func(id, uuid string, at time.Time) error {
				if id != "" && a.ID != "" && id != string(a.ID) || uuid != "" && a.UUID != "" && uuid != a.UUID {
					return errFeed
				}
				row.Until = earliest(row.Until, at)
				return nil
			}); err != nil {
				return err
			}
			switch a.Type {
			case "ip-src", "ip-dst":
				row.Kind = TypeIP
				row.Direction = map[string]string{"ip-src": "src_ip", "ip-dst": "dst_ip"}[a.Type]
			case "domain", "hostname":
				row.Kind = TypeDomain
			case "sha256", "filename|sha256":
				row.Kind = TypeSHA256
			default:
				row.Disabled = "unsupported"
			}
			value := a.Value
			if a.Type == "filename|sha256" {
				i := strings.LastIndex(value, "|")
				if i > 0 {
					value = value[i+1:]
				} else if !deleted {
					return errFeed
				}
			}
			if row.Kind != "" {
				var ok bool
				row.Value, ok = canonicalValue(row.Kind, value)
				if !ok && row.Kind == TypeIP {
					if network, e := netip.ParsePrefix(value); e == nil {
						if network.Addr().Is4In6() && network.Bits() >= 96 {
							network = netip.PrefixFrom(network.Addr().Unmap(), network.Bits()-96)
						}
						if network.Bits() == network.Addr().BitLen() {
							row.Value = network.Addr().String()
						} else {
							row.Value = network.Masked().String()
						}
						ok = true
					}
				}
				if !ok && !deleted {
					return errFeed
				}
			}
			if deleted {
				row.Disabled = "deleted"
			} else if !ids && row.Disabled == "" {
				row.Disabled = "IDS disabled"
			}
			f.Items = append(f.Items, row)
			return nil
		})
	}
	if err := readAttrs(e.Attribute, ref+".Attribute"); err != nil {
		return err
	}
	if len(e.Object) > 0 {
		return p.each(e.Object, func(n int, obj json.RawMessage) error {
			var o struct {
				Attribute json.RawMessage
				Deleted   json.RawMessage
			}
			if json.Unmarshal(obj, &o) != nil {
				return errFeed
			}
			deleted, err := mispBool(o.Deleted)
			if err != nil {
				return err
			}
			start := len(f.Items)
			if err := readAttrs(o.Attribute, fmt.Sprintf("%s.Object[%d].Attribute", ref, n)); err != nil {
				return err
			}
			if deleted {
				for j := start; j < len(f.Items); j++ {
					f.Items[j].Disabled = "deleted"
				}
			}
			return nil
		})
	}
	return nil
}

func (f *Feed) currentMISP() error {
	best := map[string]int{}
	for i, item := range f.Items {
		if old, ok := best[item.ID]; ok {
			f.Superseded++
			prior := f.Items[old]
			if prior.Modified.After(item.Modified) {
				continue
			}
			// Some events carry no modification timestamp. Never pick an active
			// value on an unresolved tie with an explicit deletion or IDS opt-out.
			if prior.Modified.Equal(item.Modified) {
				if prior.Disabled != "" && item.Disabled == "" {
					continue
				}
				if prior.Disabled == item.Disabled && (prior.Kind != item.Kind || prior.Value != item.Value || prior.Direction != item.Direction) {
					return errFeed
				}
				f.Items[i].Until = earliest(prior.Until, item.Until)
			}
		}
		best[item.ID] = i
	}
	current := make([]FeedItem, 0, len(best))
	for i, row := range f.Items {
		if best[row.ID] == i {
			if row.Kind == "" || row.Value == "" {
				f.Unsupported++
				continue
			}
			current = append(current, row)
		}
	}
	f.Items = current
	return nil
}
