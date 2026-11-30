package indicators

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kenzietann/omamori/internal/event"
)

func TestSTIXValidityAndLatestRevision(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	indicator := func(id, pattern string, updated time.Time) map[string]any {
		return map[string]any{"type": "indicator", "id": "indicator--" + id, "spec_version": "2.1", "modified": updated, "valid_from": now.Add(-time.Hour), "valid_until": now.Add(time.Hour), "pattern_type": "stix", "pattern": pattern, "created_by_ref": "identity--publisher"}
	}
	active := indicator("one", "[domain-name:value = 'bad.example.test']", now)
	replaced := indicator("two", "[ipv4-addr:value = '192.0.2.8']", now)
	unsupported := indicator("two", "[ipv4-addr:value = '192.0.2.8' OR ipv4-addr:value = '192.0.2.9']", now.Add(time.Minute))
	r := indicator("three", "[ipv4-addr:value = '192.0.2.3']", now)
	r["revoked"] = true
	exp := indicator("four", "[file:hashes.'SHA-256' = '"+hash+"']", now)
	exp["valid_until"] = now
	pending := indicator("five", "[ipv6-addr:value = '2001:db8::1']", now)
	pending["valid_from"] = now.Add(time.Minute)
	data, _ := json.Marshal(map[string]any{"type": "bundle", "objects": []any{active, r, exp, pending, unsupported, replaced, map[string]any{"type": "identity", "id": "identity--publisher", "name": "Blue SOC"}}})
	f, err := ParseFeed(t.Context(), "stix", data, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	l := f.ListAt(now)
	if l.Len() != 1 || f.Unsupported != 1 || f.Superseded != 1 || l.HasHash(hash) {
		t.Fatalf("%s %+v", l.FeedSummary(), f)
	}
	for k, want := range map[string]bool{"bad.example.test": true, "other.bad.example.test": false, "example.test": false} {
		fields := map[string]string{"dns_query": k}
		l.Enrich([]event.Event{{Fields: fields}})
		if (fields[Field] != "") != want || want && (!strings.Contains(fields[SourceField], "Blue SOC") || fields[ExpiryField] == "" || fields[IDField] != "indicator--one") {
			t.Fatal(fields)
		}
	}
}
func TestMISPDisabledAndLocalExpiry(t *testing.T) {
	raw := []byte(`{"response":[{"Event":{"uuid":"test-event","Orgc":{"name":"SOC"},"Attribute":[{"type":"ip-src","uuid":"attr-1","value":"192.0.2.1","to_ids":"1","timestamp":"100"},{"type":"domain","uuid":"attr-2","value":"demo.test","to_ids":true,"timestamp":"100"},{"type":"domain","uuid":"attr-2","value":"demo.test","deleted":true,"timestamp":"101"},{"type":"sha256","uuid":"attr-3","value":"` + hash + `","to_ids":false}],"Object":[{"Attribute":[{"type":"hostname","value":"host.test","to_ids":true,"last_seen":"2021-01-01T00:00:00Z"}]}]}}]}`)
	now := time.Now().UTC()
	f, err := ParseFeed(t.Context(), "misp", raw, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	a, i := f.Counts(now)
	if a != 2 || i != 2 || f.Superseded != 1 || f.ListAt(now.Add(time.Hour)).Len() != 0 {
		t.Fatalf("%d %d %+v", a, i, f)
	}
}

func TestPermanentSTIXRevocationCannotBeOverridden(t *testing.T) {
	base := map[string]any{"type": "indicator", "id": "indicator--a", "spec_version": "2.1", "valid_from": "2020-01-01T00:00:00Z", "modified": "2020-02-01T00:00:00Z", "revoked": true, "pattern_type": "stix", "pattern": "[ipv4-addr:value = '192.0.2.7']"}
	later := map[string]any{"type": "indicator", "id": "indicator--a", "spec_version": "2.1", "modified": "2020-03-01T00:00:00Z", "valid_from": "2020-01-01T00:00:00Z", "pattern_type": "stix", "pattern": "[ipv4-addr:value = '192.0.2.7']"}
	for _, items := range [][]any{{base, later}, {later, base}} {
		data, _ := json.Marshal(map[string]any{"type": "bundle", "objects": items})
		if _, err := ParseFeed(t.Context(), "stix", data, time.Time{}); err == nil {
			t.Fatal("accepted a version after revocation")
		}
	}
}

func TestMISPDirectionPrefixesAndProvenance(t *testing.T) {
	raw := []byte(`{"Event":{"uuid":"evt","Attribute":[
{"type":"ip-dst","uuid":"net","value":"192.0.2.8/24","to_ids":true},
{"type":"ip-dst","uuid":"exact","value":"192.0.2.9","to_ids":true},
{"type":"ip-src","uuid":"src","value":"192.0.2.9","to_ids":true},
{"type":"ip-src","uuid":"v6","value":"2001:db8::/48","to_ids":true},
{"type":"ip-dst","uuid":"v4in6","value":"::ffff:203.0.113.9/120","to_ids":true}]}}`)
	f, err := ParseFeed(t.Context(), "misp", raw, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	l := f.ListAt(time.Now())
	for _, tc := range []struct{ field, value, id, observable string }{
		{"dst_ip", "192.0.2.9", "exact", "192.0.2.9"}, {"src_ip", "192.0.2.9", "src", "192.0.2.9"}, {"dst_ip", "192.0.2.10", "net", "192.0.2.0/24"},
		{"src_ip", "192.0.2.10", "", ""}, {"url", "http://192.0.2.9/", "", ""}, {"src_ip", "2001:db8::55", "v6", "2001:db8::/48"},
		{"dst_ip", "2001:db8::55", "", ""}, {"dst_ip", "203.0.113.55", "v4in6", "203.0.113.0/24"},
	} {
		fields := map[string]string{tc.field: tc.value}
		l.Enrich([]event.Event{{Fields: fields}})
		if fields[IDField] != tc.id || fields[Field] != tc.observable {
			t.Errorf("%s %s: %+v", tc.field, tc.value, fields)
		}
	}
}

func TestMISPExpirySightingsInNestedAndEventExports(t *testing.T) {
	raw := []byte(`{"response":[{"Event":{"uuid":"evt","Attribute":[
{"type":"domain","id":"10","uuid":"d","value":"demo.test","to_ids":true,"Sighting":[{"type":"2","date_sighting":"300"}]},
{"type":"domain","id":"11","uuid":"b","value":"b.test","to_ids":true,"Sighting":[{"type":"0","date_sighting":"20"},{"type":"1","date_sighting":"21"}]},
{"type":"domain","id":"12","uuid":"c","value":"c.test","to_ids":true}],
"Sighting":[{"type":2,"attribute_uuid":"c","date_sighting":180}]},"Sighting":[{"type":"2","attribute_id":"10","date_sighting":"200"}]}]}`)
	f, err := ParseFeed(t.Context(), "misp", raw, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		at    int64
		count int
	}{{100, 3}, {180, 2}, {200, 1}, {400, 1}} {
		if got := f.ListAt(time.Unix(tc.at, 0)).Len(); got != tc.count {
			t.Fatal(tc, got, f.Items)
		}
	}
	cut, err := ParseFeed(t.Context(), "misp", raw, time.Unix(150, 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range cut.Items {
		if !item.Until.Equal(time.Unix(150, 0)) || item.ID == "d" && !item.SourceUntil.Equal(time.Unix(200, 0)) || item.ID == "b" && !item.SourceUntil.IsZero() {
			t.Fatalf("local and source expiry must remain distinct: %+v", item)
		}
	}
}
