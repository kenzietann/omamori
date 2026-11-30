package toolreview

import (
	"strings"
	"testing"
)

const sandboxHash = "45E7D311CE0D4943BBFD025D282A06C2D47BF5D74A47F69D6940F7A23C1D643B"
const sandboxJSON = `{"info":{"ended":"2026-11-18 12:00:00","timeout":false,"duration":20},"target":{"file":{"sha256":"` + sandboxHash + `","pe":{"raw":"unretained"}}},
"behavior":{"processes":[{"process_id":100,"parent_id":4,"process_name":"sample.exe","calls":[{"api":"unretained","arguments":["unretained"]}]}],"summary":{"write_files":["C:\\temp\\example.txt"],"write_keys":["HKCU\\example"],"mutexes":["example-lock"],"executed_commands":["unretained"]}},
"signatures":[{"name":"test-signature","severity":2,"description":"unretained","data":["unretained"]}],"network":{"tcp":[{"src":"192.0.2.1","dst":"192.0.2.2","sport":12345,"dport":443,"payload":"unretained"}],"domains":[{"domain":"demo.example","ip":""}],"hosts":[{"ip":"192.0.2.2"}],"http":[{"body":"unretained"}]},"debug":{"errors":[],"log":"unretained"}} `

func TestSavedSandboxRecordsKeepSampleHashAndSource(t *testing.T) {
	r, err := Parse(t.Context(), "sandbox", []byte(sandboxJSON))
	if err != nil || r.Partial || len(r.Rows) != 8 {
		t.Fatal(r, err)
	}
	sigs := 0
	for _, row := range r.Rows {
		if row.Fields["sha256"] != strings.ToLower(sandboxHash) || !strings.HasPrefix(row.Ref, "$.") {
			t.Fatal(row)
		}
		for _, value := range row.Fields {
			if strings.Contains(value, "unretained") {
				t.Fatal(row)
			}
		}
		if row.Level != "" {
			sigs++
			if row.Ref != "$.signatures[0]" || row.Fields["signature"] != "test-signature" || row.Level != "informational" {
				t.Fatal(row)
			}
		}
	}
	if sigs != 1 {
		t.Fatal(sigs)
	}
	cuckoo := strings.NewReplacer(`"process_id":100,"parent_id":4`, `"pid":100,"ppid":4`, `"write_files"`, `"file_written"`, `"write_keys"`, `"regkey_written"`, `"mutexes"`, `"mutex"`, `[{"ip":"192.0.2.2"}]`, `["192.0.2.2"]`).Replace(sandboxJSON)
	r, err = Parse(t.Context(), "sandbox", []byte(cuckoo))
	if err != nil || r.Partial || len(r.Rows) != 8 {
		t.Fatal(r, err)
	}
}

func TestSandboxCoverageAndMalformed(t *testing.T) {
	for _, bad := range [][2]string{{"false", "true"}, {`"errors":[]`, `"errors":["sandbox warning"]`}, {"2026-11-18 12:00:00", "none"}} {
		r, err := Parse(t.Context(), "sandbox", []byte(strings.Replace(sandboxJSON, bad[0], bad[1], 1)))
		if err != nil || !r.Partial || len(r.Rows) == 0 {
			t.Fatal(r, err)
		}
	}
	for _, changes := range [][2]string{{sandboxHash, "unknown"}, {"192.0.2.1", "invalid"}, {"12345", "90000"}, {`"process_id":100`, `"process_id":100,"pid":101`}, {"example-lock", strings.Repeat("m", 2049)}} {
		r, err := Parse(t.Context(), "sandbox", []byte(strings.Replace(sandboxJSON, changes[0], changes[1], 1)))
		if err == nil || len(r.Rows) > 0 {
			t.Fatal(r, err)
		}
	}
	if _, err := Parse(t.Context(), "sandbox", []byte(`{"target":{"file":{"sha256":"`+sandboxHash+`"}}}`)); err == nil {
		t.Fatal("accepted a bare hash")
	}
}
