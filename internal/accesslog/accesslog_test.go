package accesslog

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for name, test := range map[string]struct {
		line, address, method, target, agent string
		status                               int
	}{
		"combined":         {`203.0.113.9 - - [02/Jan/2027:20:00:00 +0900] "GET /a?b=c HTTP/1.1" 404 12 "-" "curl/8"`, "203.0.113.9", "GET", "/a?b=c", "curl/8", 404},
		"common":           {`203.0.113.9 - bob [02/Jan/2027:20:00:00 +0900] "POST /login HTTP/2.0" 401 -`, "203.0.113.9", "POST", "/login", "", 401},
		"ipv6":             {`2001:db8::1 - - [02/Jan/2027:20:00:00 +0900] "GET / HTTP/1.1" 200 12 "-" "x"`, "2001:db8::1", "GET", "/", "x", 200},
		"escaped quote":    {`203.0.113.9 - - [02/Jan/2027:20:00:00 +0900] "GET /\"x HTTP/1.1" 200 12 "-" "a\"b"`, "203.0.113.9", "GET", `/\"x`, `a\"b`, 200},
		"nginx escape":     {`203.0.113.9 - - [02/Jan/2027:20:00:00 +0900] "GET /?q=\x22\x3Cb HTTP/1.1" 200 12 "-" "x"`, "203.0.113.9", "GET", `/?q="<b`, "x", 200},
		"json":             {`{"time":"2026-12-31T09:29:18+00:00","address":"203.0.113.9","method":"GET","path":"/api/markets","status":200,"bytes":628,"seconds":0.004}`, "203.0.113.9", "GET", "/api/markets", "", 200},
		"docker":           {`{"log":"{\"address\":\"203.0.113.9\",\"method\":\"GET\",\"path\":\"/x\",\"status\":200}\n","stream":"stdout","time":"2026-12-31T09:29:18Z"}`, "203.0.113.9", "GET", "/x", "", 200},
		"caddy":            {`{"ts":1767000000.5,"request":{"client_ip":"203.0.113.9","method":"GET","uri":"/x?y=1","headers":{"User-Agent":["Firefox"]}},"status":200,"size":5}`, "203.0.113.9", "GET", "/x?y=1", "Firefox", 200},
		"address and port": {`{"ip":"203.0.113.9:5123","method":"GET","url":"/x","status":"403"}`, "203.0.113.9", "GET", "/x", "", 403},
		"mapped ipv4":      {`{"ip":"::ffff:203.0.113.9","method":"GET","url":"/x","status":200}`, "203.0.113.9", "GET", "/x", "", 200},
	} {
		got, ok := Parse(test.line)
		if !ok || got.Address.String() != test.address || got.Method != test.method || got.Target != test.target || got.Status != test.status || got.UserAgent != test.agent {
			t.Errorf("%s: %v %+v", name, ok, got)
		}
		if name != "address and port" && name != "mapped ipv4" && name != "docker" && got.Time.IsZero() {
			t.Errorf("%s: no time", name)
		}
	}
	for _, line := range []string{"", "hello", "{", `{"message":"started"}`, `not-an-address - - [02/Jan/2027:20:00:00 +0900] "GET / HTTP/1.1" 200 1`, `{"log":"{\"log\":\"x\",\"stream\":\"a\"}","stream":"a"}`} {
		if got, ok := Parse(line); ok {
			t.Errorf("%q was read as %+v", line, got)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(`203.0.113.9 - - [02/Jan/2027:20:00:00 +0900] "GET /a HTTP/1.1" 404 12 "-" "curl/8"`)
	f.Add(`{"ip":"203.0.113.9","method":"GET","url":"/x","status":200,"ts":1e300}`)
	f.Fuzz(func(t *testing.T, line string) {
		if got, ok := Parse(line); ok && (!got.Address.IsValid() || len(got.Target) > maxTarget || strings.Contains(got.Address.String(), "%")) {
			t.Errorf("%q gives %+v", line, got)
		}
	})
}
