package toolreview

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type sandboxImport struct {
	report *Report
	hash   string
	ctx    context.Context
}

func (s sandboxImport) section(path string, raw json.RawMessage, decode func(json.RawMessage) (map[string]string, error)) error {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	return array(s.ctx, raw, func(i int, obj json.RawMessage) error {
		fields, err := decode(obj)
		if err != nil {
			return err
		}
		fields["sha256"] = s.hash
		row := Row{Ref: fmt.Sprintf("$.%s[%d]", path, i), Fields: fields}
		if fields["signature"] != "" {
			row.Level = "informational"
			row.Title = "Sandbox reported a behavior signature"
		}
		return s.report.add(row)
	})
}

func sandboxProcess(data json.RawMessage) (map[string]string, error) {
	var p struct {
		PID, PPID *uint32
		ProcessID *uint32 `json:"process_id"`
		ParentID  *uint32 `json:"parent_id"`
		Name      string  `json:"process_name"`
	}
	if json.Unmarshal(data, &p) != nil || strings.TrimSpace(p.Name) == "" {
		return nil, errFormat
	}
	if p.PID == nil {
		p.PID = p.ProcessID
	}
	if p.PPID == nil {
		p.PPID = p.ParentID
	}
	if p.PID == nil || (p.ProcessID != nil && *p.PID != *p.ProcessID) || (p.ParentID != nil && *p.PPID != *p.ParentID) {
		return nil, errFormat
	}
	fields := map[string]string{"action": "sandbox_process", "process": p.Name, "pid": fmt.Sprint(*p.PID)}
	if p.PPID != nil {
		fields["ppid"] = fmt.Sprint(*p.PPID)
	}
	return fields, nil
}

func sandboxSignature(data json.RawMessage) (map[string]string, error) {
	var sig struct {
		Name     string
		Severity *int
	}
	if json.Unmarshal(data, &sig) != nil || strings.TrimSpace(sig.Name) == "" {
		return nil, errFormat
	}
	fields := map[string]string{"action": "sandbox_signature", "signature": sig.Name}
	if sig.Severity != nil {
		fields["scanner_severity"] = strconv.Itoa(*sig.Severity)
	}
	return fields, nil
}

func sandboxFlow(protocol string) func(json.RawMessage) (map[string]string, error) {
	return func(data json.RawMessage) (map[string]string, error) {
		var conn struct {
			Src, Dst     string
			Sport, Dport *uint16
		}
		if json.Unmarshal(data, &conn) != nil {
			return nil, errFormat
		}
		src, err1 := netip.ParseAddr(conn.Src)
		dst, err2 := netip.ParseAddr(conn.Dst)
		if err1 != nil || err2 != nil || src.Zone() != "" || dst.Zone() != "" || conn.Dport == nil || conn.Sport == nil {
			return nil, errFormat
		}
		return map[string]string{"action": "sandbox_flow", "src_ip": src.Unmap().String(), "dst_ip": dst.Unmap().String(), "src_port": fmt.Sprint(*conn.Sport), "dst_port": fmt.Sprint(*conn.Dport), "protocol": protocol}, nil
	}
}

func sandboxHost(data json.RawMessage) (map[string]string, error) {
	var ip string
	if data[0] == '"' {
		if json.Unmarshal(data, &ip) != nil {
			return nil, errFormat
		}
	} else {
		var host struct{ IP string }
		if json.Unmarshal(data, &host) != nil {
			return nil, errFormat
		}
		ip = host.IP
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return nil, errFormat
	}
	return map[string]string{"action": "sandbox_host", "address": addr.Unmap().String()}, nil
}

func sandboxDomain(data json.RawMessage) (map[string]string, error) {
	var host struct{ Domain string }
	if json.Unmarshal(data, &host) != nil || strings.TrimSpace(host.Domain) == "" {
		return nil, errFormat
	}
	return map[string]string{"action": "sandbox_domain", "domain": host.Domain}, nil
}

func sandboxValue(action, field string) func(json.RawMessage) (map[string]string, error) {
	return func(data json.RawMessage) (map[string]string, error) {
		var text string
		if json.Unmarshal(data, &text) != nil || strings.TrimSpace(text) == "" {
			return nil, errFormat
		}
		return map[string]string{"action": action, field: text}, nil
	}
}

// Some Cuckoo registry summaries carry [key, type, data]. Only the key is retained.
func sandboxRegistry(raw json.RawMessage) (map[string]string, error) {
	if raw[0] == '[' {
		d := json.NewDecoder(bytes.NewReader(raw))
		if _, err := d.Token(); err != nil || !d.More() {
			return nil, errFormat
		}
		var key json.RawMessage
		if err := d.Decode(&key); err != nil {
			return nil, errFormat
		}
		raw = key
	}
	return sandboxValue("registry_written", "registry_key")(raw)
}

func (r *Report) sandbox(ctx context.Context, data []byte) error {
	var input struct {
		Target struct{ File struct{ SHA256 string } }
		Info   struct {
			Ended    string
			Timeout  bool
			Duration *int
		}
		Debug      struct{ Errors json.RawMessage }
		Signatures json.RawMessage
		Behavior   struct {
			Processes json.RawMessage
			Summary   struct {
				WriteFiles     json.RawMessage `json:"write_files"`
				FileWritten    json.RawMessage `json:"file_written"`
				WriteKeys      json.RawMessage `json:"write_keys"`
				RegKeyWritten  json.RawMessage `json:"regkey_written"`
				Mutexes, Mutex json.RawMessage
			}
		}
		Network struct{ Hosts, Domains, TCP, UDP json.RawMessage }
	}
	if json.Unmarshal(data, &input) != nil || len(input.Target.File.SHA256) != 64 {
		return errFormat
	}
	if _, err := hex.DecodeString(input.Target.File.SHA256); err != nil {
		return errFormat
	}
	load := sandboxImport{r, strings.ToLower(input.Target.File.SHA256), ctx}
	summary := input.Behavior.Summary
	var supplied int
	for _, sec := range []struct {
		path  string
		raw   json.RawMessage
		parse func(json.RawMessage) (map[string]string, error)
	}{
		{"behavior.processes", input.Behavior.Processes, sandboxProcess}, {"signatures", input.Signatures, sandboxSignature},
		{"behavior.summary.write_files", summary.WriteFiles, sandboxValue("file_written", "file")},
		{"behavior.summary.file_written", summary.FileWritten, sandboxValue("file_written", "file")},
		{"behavior.summary.write_keys", summary.WriteKeys, sandboxValue("registry_written", "registry_key")},
		{"behavior.summary.regkey_written", summary.RegKeyWritten, sandboxRegistry},
		{"behavior.summary.mutexes", summary.Mutexes, sandboxValue("mutex_seen", "mutex")},
		{"behavior.summary.mutex", summary.Mutex, sandboxValue("mutex_seen", "mutex")},
		{"network.hosts", input.Network.Hosts, sandboxHost}, {"network.domains", input.Network.Domains, sandboxDomain},
		{"network.tcp", input.Network.TCP, sandboxFlow("tcp")}, {"network.udp", input.Network.UDP, sandboxFlow("udp")},
	} {
		if len(sec.raw) > 0 && !bytes.Equal(sec.raw, []byte("null")) {
			supplied++
		}
		if err := load.section(sec.path, sec.raw, sec.parse); err != nil {
			return err
		}
	}
	if supplied == 0 {
		return errFormat
	}
	var reportedErrors int
	if raw := input.Debug.Errors; len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
		if err := array(ctx, raw, func(int, json.RawMessage) error { reportedErrors++; return nil }); err != nil {
			return err
		}
	}
	_, localTimeErr := time.Parse(time.DateTime, input.Info.Ended)
	_, zonedTimeErr := time.Parse(time.RFC3339Nano, input.Info.Ended)
	reportedArray := func(raw json.RawMessage) bool { return len(raw) > 0 && raw[0] == '[' }
	networkPresent := reportedArray(input.Network.Hosts) || reportedArray(input.Network.Domains) || reportedArray(input.Network.TCP) || reportedArray(input.Network.UDP)
	r.Partial = localTimeErr != nil && zonedTimeErr != nil || input.Info.Timeout || input.Info.Duration != nil && *input.Info.Duration < 0 || reportedErrors > 0 || len(r.Rows) == 0 || !reportedArray(input.Behavior.Processes) || !reportedArray(input.Signatures) || !networkPresent
	r.Summary = fmt.Sprintf("%d selected sandbox observations from %d supplied sections. %d analysis errors reported.", len(r.Rows), supplied, reportedErrors)
	return nil
}
