package aiwatch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kenzietann/omamori/internal/strictjson"
)

var categories = map[string]struct{ subject, next string }{
	"authentication": {"authentication activity", "Inspect neighboring logins for the cited account and compare the source with known access."},
	"privilege":      {"privilege use", "Check the account, requested privileges and associated change record."},
	"process":        {"process activity", "Inspect the process lineage and compare its command with the expected software on this host."},
	"persistence":    {"service or startup changes", "Review the cited service or startup configuration and its change history."},
	"network":        {"network activity", "Compare the cited endpoints with expected connections for this process."},
	"data_access":    {"file or data access", "Check the cited resource, actor and expected access pattern."},
	"defense_change": {"changes to security controls", "Inspect the configuration change and confirm its purpose with the host owner."},
	"other":          {"unusual host activity", "Inspect the cited observations and surrounding host timeline."},
}

var responseKeys = map[string]bool{"findings": true, "category": true, "relation": true, "evidence": true, "event": true, "field": true, "value": true}

type citation struct{ Event, Field, Value string }

// A compact fact reference selects a field from the exact snapshot. The
// expanded form can instead cite an exact substring in a long command/message.
const selectedField = "\x00selected-field"

func (c *citation) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var ref string
		if json.Unmarshal(data, &ref) != nil {
			return ErrResponse
		}
		id, field, ok := strings.Cut(ref, ".")
		if !ok || id == "" || field == "" {
			return ErrResponse
		}
		*c = citation{id, field, selectedField}
		return nil
	}
	type expanded citation
	var parsed expanded
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&parsed) != nil || parsed.Value == selectedField {
		return ErrResponse
	}
	*c = citation(parsed)
	return nil
}

type proposed struct {
	Category, Relation string
	Evidence           []citation
}
type reply struct{ Findings []proposed }

type fact struct {
	local        bool
	row          int
	field, value string
}

func placeholder(s string) bool {
	for _, prefix := range []string{"[SECRET:", "[EXAMPLE:", "[PHONE:", "[MYNUMBER:", "[NUMBERLIKE:"} {
		if strings.Contains(s, prefix) {
			return true
		}
	}
	return strings.Contains(s, "…") || strings.TrimSpace(s) == ""
}
func validQuote(k, actual, quote string) bool {
	if quote == "" || len(quote) > 320 || placeholder(quote) {
		return false
	}
	if k == "command" || k == "message" {
		return actual == quote || utf8.RuneCountInString(quote) >= 8 && strings.Contains(actual, quote)
	}
	return actual == quote
}
func check(p prepared, text string) ([]Finding, int, error) {
	var response reply
	if strictjson.Decode([]byte(text), maxResponseBytes, responseKeys, &response) != nil || response.Findings == nil || len(response.Findings) > MaxFindings {
		return nil, 0, fmt.Errorf("%w: invalid structured JSON or finding count", ErrResponse)
	}
	lookup := map[string]int{}
	for i, r := range p.rows {
		lookup[r.ID] = i
	}
	out := make([]Finding, 0, len(response.Findings))
	seen := map[string]int{}
	suppressed := 0
	for _, item := range response.Findings {
		if _, valid := categories[item.Category]; !valid || len(item.Evidence) < 1 || len(item.Evidence) > 12 {
			return nil, 0, fmt.Errorf("%w: unsupported category or citation count", ErrResponse)
		}
		var cites []fact
		var indices []int
		pairs := map[[2]string]bool{}
		for _, c := range item.Evidence {
			i, ok := lookup[c.Event]
			if !ok {
				return nil, 0, fmt.Errorf("%w: unknown event reference", ErrResponse)
			}
			k := [2]string{c.Event, c.Field}
			actual := p.rows[i].Fields[c.Field]
			if c.Value == selectedField {
				if actual == "" {
					return nil, 0, fmt.Errorf("%w: missing field reference", ErrResponse)
				}
				c.Value = actual
			} else if !validQuote(c.Field, actual, c.Value) {
				return nil, 0, fmt.Errorf("%w: evidence value mismatch", ErrResponse)
			}
			if pairs[k] {
				return nil, 0, fmt.Errorf("%w: duplicate reference", ErrResponse)
			}
			pairs[k] = true
			cites = append(cites, fact{row: i, field: c.Field, value: c.Value})
			if !slices.Contains(indices, i) {
				indices = append(indices, i)
			}
		}
		// A compact response only selects a hypothesis and witnesses. Local
		// code proves the relationship between records. An explicit relation
		// from an older prompt is a factual claim and must be true as supplied.
		inferred := item.Relation == ""
		if inferred {
			cites = behaviorContext(p, indices, cites, item.Category)
			if len(indices) == 1 {
				item.Relation = "single"
			} else {
				cites = addSharedContext(p, indices, cites)
				item.Relation = "sequence"
				if _, ok := checkedRelation(p, item.Relation, indices, cites); !ok {
					item.Relation = "shared_value"
				}
			}
		}
		relation, ok := checkedRelation(p, item.Relation, indices, cites)
		if !ok {
			if inferred {
				suppressed++
				continue
			}
			return nil, 0, fmt.Errorf("%w: relation is not supported by the cited evidence", ErrResponse)
		}
		ids := make([]string, 0, len(indices))
		for _, i := range indices {
			ids = append(ids, p.events[i].ID)
		}
		sorted := slices.Clone(ids)
		sort.Strings(sorted)
		key := strings.Join(sorted, "\x00")
		high := highAuth(p, item, indices, cites)
		if !high && !behavioralSupport(item.Category, cites) {
			suppressed++
			continue
		}
		spec := categories[item.Category]
		f := Finding{Category: item.Category, Relation: item.Relation, Level: "medium", Summary: "AI hypothesis about " + spec.subject + ". " + relation, NextStep: spec.next, EventIDs: ids}
		if high {
			f.Level = "high"
			f.Summary += fmt.Sprintf(" The supplied SSH observations show %d failures followed by a success for the same account and source address.", len(indices)-1)
		}
		for _, c := range cites {
			f.Evidence = append(f.Evidence, Evidence{LocalContext: c.local, EventID: p.events[c.row].ID, Field: c.field, Value: c.value})
		}
		if prior, ok := seen[key]; ok {
			if f.Level == "high" && out[prior].Level != "high" || f.Level == out[prior].Level && len(f.Evidence) > len(out[prior].Evidence) {
				out[prior] = f
			}
			suppressed++
			continue
		}
		seen[key] = len(out)
		out = append(out, f)
	}
	return out, suppressed, nil
}

func usefulLink(c fact) bool {
	if placeholder(c.value) || c.value == "-" || c.value == "unknown" {
		return false
	}
	switch c.field {
	case "user", "target_user", "process", "unit", "file", "sha256", "src_ip", "dst_ip", "parent_process", "program":
		return true
	case "command", "message":
		return artifact(c.value)
	}
	return false
}
func sharedFact(indices []int, cites []fact) (fact, bool) {
	for _, f := range cites {
		if f.row != indices[0] || !usefulLink(f) {
			continue
		}
		shared := true
		for _, idx := range indices[1:] {
			if !slices.ContainsFunc(cites, func(c fact) bool { return c.row == idx && c.value == f.value && c.field == f.field }) {
				shared = false
				break
			}
		}
		if shared {
			return f, true
		}
	}
	return fact{}, false
}

// Concrete behavioral evidence can carry its own native attribution, even if
// the model selected just the behavior. A metadata-only nomination never gets
// promoted by attaching details the model did not select.
func behaviorContext(p prepared, indices []int, cites []fact, category string) []fact {
	if !slices.ContainsFunc(cites, func(c fact) bool {
		switch c.field {
		case "command", "file", "sha256", "program":
			return !placeholder(c.value)
		case "outcome":
			return category == "authentication" && c.value == "failure"
		case "message":
			return artifact(c.value) && !placeholder(c.value)
		}
		return false
	}) {
		return cites
	}
	var fields []string
	switch category {
	case "authentication":
		fields = []string{"service", "user", "src_ip"}
	case "privilege":
		fields = []string{"service", "target_user", "user"}
	case "process":
		fields = []string{"process", "user"}
	case "data_access":
		fields = []string{"process", "user"}
	case "persistence", "defense_change":
		fields = []string{"unit", "process"}
	default:
		return cites
	}
	for _, idx := range indices {
		for _, k := range fields {
			if len(cites) >= 24 {
				return cites
			}
			v := p.rows[idx].Fields[k]
			if v == "" || placeholder(v) || slices.ContainsFunc(cites, func(c fact) bool { return c.row == idx && c.field == k }) {
				continue
			}
			cites = append(cites, fact{local: true, row: idx, field: k, value: v})
		}
	}
	return cites
}

// When the model cites concrete behavior from different records, retain the
// matching actor/resource directly from the shown rows if it omitted that
// context. Selecting only service labels still cannot qualify a finding.
func addSharedContext(p prepared, indices []int, cites []fact) []fact {
	if _, ok := sharedFact(indices, cites); ok {
		return cites
	}
	for _, key := range []string{"user", "src_ip", "dst_ip", "file", "sha256", "unit", "process"} {
		value := p.rows[indices[0]].Fields[key]
		if !usefulLink(fact{field: key, value: value}) {
			continue
		}
		if !slices.ContainsFunc(indices[1:], func(i int) bool { return p.rows[i].Fields[key] != value }) {
			for _, i := range indices {
				if !slices.ContainsFunc(cites, func(c fact) bool { return c.row == i && c.field == key }) {
					cites = append(cites, fact{local: true, row: i, field: key, value: value})
				}
			}
			break
		}
	}
	return cites
}

func checkedRelation(p prepared, relation string, indices []int, cites []fact) (string, bool) {
	n := len(indices)
	if n == 0 {
		return "", false
	}
	switch relation {
	case "single":
		return "One native event supplies the cited observations.", n == 1
	case "unique_in_window":
		if n != 1 {
			return "", false
		}
		for _, c := range cites {
			if !usefulLink(c) || p.rows[c.row].Fields[c.field] != c.value {
				continue
			}
			matches := 0
			for _, row := range p.rows {
				if row.Fields[c.field] == c.value {
					matches++
				}
			}
			if matches == 1 {
				return fmt.Sprintf("The cited %s value appears once among the %d supplied events.", c.field, len(p.rows)), true
			}
		}
		return "", false
	case "shared_value", "sequence":
		if n < 2 {
			return "", false
		}
		lo, hi := p.events[indices[0]].Time, p.events[indices[0]].Time
		for _, i := range indices[1:] {
			at := p.events[i].Time
			if at.Before(lo) {
				lo = at
			}
			if at.After(hi) {
				hi = at
			}
		}
		if hi.Sub(lo) > time.Hour {
			return "", false
		}
		link, ok := sharedFact(indices, cites)
		if !ok {
			return "", false
		}
		if relation == "sequence" {
			for j := 1; j < n; j++ {
				// The model only sees timestamps at whole-second precision.
				if p.events[indices[j]].Time.Unix() <= p.events[indices[j-1]].Time.Unix() {
					return "", false
				}
			}
			return fmt.Sprintf("%d events occurred in chronological order and share an observed %s value.", n, link.field), true
		}
		return fmt.Sprintf("%d events share an observed %s value within one hour.", n, link.field), true
	}
	return "", false
}

// A generic failure, PID, service name or the word "error" alone is insufficient.
// Unknown behavior can qualify through grounded command/resource details without
// matching a built-in signature. Classification remains a model hypothesis.
func artifact(value string) bool {
	return len(value) >= 8 && (strings.Contains(value, "/") || strings.Contains(value, "\\") || strings.Contains(value, " --"))
}

func behavioralSupport(category string, cites []fact) bool {
	keys := map[string]bool{}
	observations := map[int]bool{}
	concrete, structured, actor, auth, authFailure, privilege, change := false, false, false, false, false, false, false
	processes := map[string]bool{}
	messageRows := map[int]bool{}
	for _, c := range cites {
		if placeholder(strings.TrimSuffix(c.value, "…")) {
			continue
		}
		keys[c.field] = true
		observations[c.row] = true
		switch c.field {
		case "command", "file", "sha256", "program":
			if len(strings.TrimSpace(c.value)) >= 3 && !strings.EqualFold(c.value, "unknown") {
				concrete, structured = true, true
			}
		case "message":
			if artifact(c.value) {
				messageRows[c.row] = true
				concrete = true
			}
		case "user", "target_user", "src_ip", "dst_ip", "process", "parent_process", "service", "unit":
			actor = actor || c.value != "-" && c.value != "unknown"
		}
		if c.field == "process" {
			processes[c.value] = true
		}
		switch c.field {
		case "action":
			switch c.value {
			case "login", "invalid_user", "max_auth_attempts":
				auth = true
			case "sudo", "su":
				privilege = true
			case "user_created", "group_changed", "group_member_added", "cron_replace":
				change = true
			}
		case "outcome":
			if c.value == "failure" {
				authFailure = true
			}
		case "service", "process":
			switch c.value {
			case "sshd", "sshd-session", "sshd-auth", "login", "loginwindow", "authd":
				auth = true
			case "sudo", "su":
				privilege = true
			}
		case "target_user":
			privilege = true
		}
	}
	// A path mentioned by a service error is common host noise. Free-form
	// messages alone only qualify when different processes independently
	// supply concrete resource observations.
	if !structured && (len(processes) < 2 || len(messageRows) < 2) {
		concrete = false
	}
	if len(keys) < 2 || !actor {
		return false
	}
	switch category {
	case "authentication":
		return authFailure && (auth || keys["user"] && keys["src_ip"]) && len(observations) >= 2 || auth && concrete
	case "privilege":
		return privilege && (concrete || change || len(observations) >= 2 && authFailure)
	case "process":
		return concrete && (keys["process"] || keys["parent_process"] || keys["service"] || keys["command"])
	case "persistence":
		return (concrete || change) && (keys["unit"] || containsContext(cites, "launchdaemon", "launchagent", "crontab", "cron_", "systemd/", "startup", "scheduled"))
	case "defense_change":
		return change || concrete && containsContext(cites, "audit", "firewall", "sudoers", "security policy", "endpoint protection", "logging.conf", "tccd")
	case "network":
		return (keys["src_ip"] || keys["dst_ip"]) && (concrete || len(observations) >= 2 && (keys["dst_port"] || keys["protocol"]))
	case "data_access":
		return concrete && (keys["file"] || keys["sha256"] || keys["command"] || keys["message"])
	default:
		return concrete || change
	}
}

func containsContext(cites []fact, terms ...string) bool {
	for _, c := range cites {
		v := strings.ToLower(c.value)
		for _, term := range terms {
			if strings.Contains(v, term) {
				return true
			}
		}
	}
	return false
}

// High priority is assigned only to a specific, corroborated native pattern,
// never merely because a model calls an activity severe.
func highAuth(p prepared, item proposed, indices []int, cites []fact) bool {
	if item.Category != "authentication" || item.Relation != "sequence" || len(indices) < 6 {
		return false
	}
	first := p.rows[indices[0]].Fields
	user, ip := first["user"], first["src_ip"]
	address, ipErr := netip.ParseAddr(ip)
	if ipErr != nil || address.Zone() != "" || placeholder(user) || placeholder(ip) || p.events[indices[len(indices)-1]].Time.Sub(p.events[indices[0]].Time) > 10*time.Minute {
		return false
	}
	for n, i := range indices {
		f := p.rows[i].Fields
		outcome := "failure"
		if n == len(indices)-1 {
			outcome = "success"
		}
		if f["service"] != "sshd" || f["action"] != "login" || f["user"] != user || f["src_ip"] != ip || f["outcome"] != outcome || !slices.ContainsFunc(cites, func(c fact) bool { return c.row == i && c.field == "outcome" && c.value == outcome }) {
			return false
		}
	}
	return true
}
