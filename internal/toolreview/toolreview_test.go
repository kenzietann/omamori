package toolreview

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const inventory = `<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><hostnames><hostname name="demo"/></hostnames><ports>
<port portid="443" protocol="tcp"><state state="open"/><service name="https"/><script id="secret" output="unretained"/></port>
</ports></host><host><status state="down"/><address addr="2001:db8::1" addrtype="ipv6"/></host>
<runstats><finished exit="success"/></runstats></nmaprun>`
const packages = `{"SchemaVersion":2,"Results":[{"Class":"os-pkgs","Target":"sample","Type":"debian","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0001","PkgName":"libdemo","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH","Description":"unretained"}]}]}`
const antivirus = "/tmp/file: a: Demo.Test FOUND\n/tmp/other: OK\n----------- SCAN SUMMARY -----------\nScanned files: 2\nInfected files: 1\nTime: 0.1 sec\n"
const processes = `[{"PID":12,"PPID":0,"ImageFileName":"sample.exe","CreateTime":"2023-01-01T00:00:00Z","ExitTime":null,"File output":"unretained","__children":[]}]`

func TestNormalExports(t *testing.T) {
	tests := []struct {
		kind, data, ref, field, want, level string
		count                               int
	}{
		{"nmap", inventory, "(/nmaprun/host[1]/ports/port)[1]", "address", "192.0.2.1", "", 2},
		{"trivy", packages, "$.Results[0].Vulnerabilities[0]", "vulnerability_id", "CVE-2024-0001", "high", 1},
		{"clamav", antivirus, "line 1", "file", "/tmp/file: a", "informational", 2},
		{"volatility", processes, "$[0]", "process", "sample.exe", "", 1},
	}
	for _, tc := range tests {
		t.Run(tc.kind, func(t *testing.T) {
			r, e := Parse(context.Background(), tc.kind, []byte(tc.data))
			if e != nil || r.Partial || r.Summary == "" || len(r.Rows) != tc.count {
				t.Fatalf("unexpected report: %+v, %v", r, e)
			}
			row := r.Rows[0]
			if row.Ref != tc.ref || row.Level != tc.level || row.Fields[tc.field] != tc.want || (row.Level != "" && row.Title == "") {
				t.Fatalf("unexpected evidence: %+v", row)
			}
			if strings.Contains(fmt.Sprint(r), "unretained") {
				t.Fatal("an unselected field was included")
			}
		})
	}
}

func TestIncompleteAndEmptyExports(t *testing.T) {
	tests := []struct {
		kind, data string
		rows       int
		partial    bool
	}{
		{"nmap", strings.Replace(inventory, `exit="success"`, `exit="error"`, 1), 2, true},
		{"nmap", strings.Replace(inventory, ` addrtype="ipv4"`, "", 1), 2, false},
		{"nmap", strings.Replace(inventory, "<runstats>", `<target status="skipped" reason="invalid" specification="example"/><runstats>`, 1), 2, true},
		{"nmap", strings.Replace(inventory, `<runstats><finished exit="success"/></runstats>`, "", 1), 2, true},
		{"nmap", `<nmaprun scanner="nmap"><runstats><finished exit="success"/></runstats></nmaprun>`, 0, false},
		{"trivy", `{"SchemaVersion":2,"ArtifactName":"x","Results":[]}`, 0, true},
		{"trivy", `{"SchemaVersion":2,"ArtifactName":"x"}`, 0, true},
		{"trivy", `{"SchemaVersion":2,"Results":[{"Target":"pkg","Class":"lang-pkgs"}]}`, 0, false},
		{"trivy", `{"SchemaVersion":2,"Results":[{"Target":"files","Class":"secret","Secrets":[{"Match":"private"}]}]}`, 0, true},
		{"clamav", "/tmp/file: Demo.Test FOUND\n", 1, true},
		{"clamav", strings.Repeat("-", 79) + "\n\n" + antivirus, 2, false},
		{"clamav", "/tmp/file: Permission denied ERROR\n----------- SCAN SUMMARY -----------\nTotal errors: 1\nInfected files: 0\n", 1, true},
		{"clamav", "----------- SCAN SUMMARY -----------\nScanned files: 5\nInfected files: 2\n", 0, true},
		{"clamav", "----------- SCAN SUMMARY -----------\nScanned files: 5\nInfected files: 0\nTime: 0.1 sec\n", 0, false},
		{"clamav", "----------- SCAN SUMMARY -----------\nScanned files: 5\nInfected files: 0\n", 0, true},
		{"volatility", `[]`, 0, true},
	}
	for _, tc := range tests {
		r, err := Parse(context.Background(), tc.kind, []byte(tc.data))
		if err != nil || len(r.Rows) != tc.rows || r.Partial != tc.partial {
			t.Errorf("%s: %+v %v", tc.kind, r, err)
		}
	}
}

func TestRejectMalformedOrOversizedExports(t *testing.T) {
	tests := []struct{ kind, data string }{
		{"nmap", "<other/>"}, {"nmap", inventory + "<extra/>"}, {"nmap", strings.Replace(inventory, `portid="443"`, `portid="100000"`, 1)},
		{"nmap", strings.Replace(inventory, `addr="192.0.2.1"`, `addr="no"`, 1)},
		{"trivy", `{"SchemaVersion":2}`}, {"trivy", packages + "{}"}, {"trivy", strings.Replace(packages, "HIGH", "WRONG", 1)},
		{"clamav", "arbitrary data"}, {"clamav", antivirus + "Infected files: -1\n"},
		{"volatility", `[{"PID":0}]`}, {"volatility", `[] []`}, {"volatility", strings.Replace(processes, `"__children":[]`, `"__children":[{}]`, 1)},
		{"volatility", strings.Replace(processes, "sample.exe", strings.Repeat("x", maxField+1), 1)},
		{"volatility", strings.Replace(processes, "sample.exe", `sample\u001b.exe`, 1)},
		{"clamav", strings.Repeat("sample: OK\n", maxRows+1)},
	}
	for _, tc := range tests {
		if r, e := Parse(context.Background(), tc.kind, []byte(tc.data)); e == nil || len(r.Rows) != 0 {
			t.Errorf("accepted or retained rows of invalid %s: %v", tc.kind, e)
		}
	}
	if _, err := Parse(context.Background(), "nmap", bytes.Repeat([]byte{'a'}, MaxBytes+1)); !errors.Is(err, errLimit) {
		t.Fatalf("size: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Parse(ctx, "volatility", []byte(processes)); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
