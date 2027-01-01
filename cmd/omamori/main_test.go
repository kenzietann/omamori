package main

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func try(in string, args ...string) (string, string, int) {
	var out, errs bytes.Buffer
	code := run(args, strings.NewReader(in), &out, &errs)
	return out.String(), errs.String(), code
}

func TestDemoCatchesTheAttackersOnly(t *testing.T) {
	out, _, code := try("", "demo")
	if code != 0 || !strings.Contains(out, "Would be blocked: 4") || strings.Contains(out, "Unclear") {
		t.Fatalf("%d\n%s", code, out)
	}
	for _, attacker := range []string{"198.51.100.20 ", "198.51.100.21 ", "198.51.100.22 ", "198.51.100.23 "} {
		if !strings.Contains(out, "  "+attacker) {
			t.Errorf("%s is missing:\n%s", attacker, out)
		}
	}
	if strings.Contains(out, "  203.0.113.") || strings.Contains(out, "  192.0.2.66") {
		t.Errorf("a person or the search engine is in the list:\n%s", out)
	}
}

func TestTrapCheckAndGuardWorkTogether(t *testing.T) {
	state := filepath.Join(t.TempDir(), "guard.json")
	out, _, code := try("", "trap", "--state", state)
	path := regexp.MustCompile(`/internal/export-\w+`).FindString(out)
	if code != 0 || path == "" {
		t.Fatalf("%d\n%s", code, out)
	}
	log := `203.0.113.5 - - [02/Jan/2027:20:00:00 +0900] "GET ` + path + ` HTTP/1.1" 200 12 "-" "x"` + "\n"
	if out, errs, _ := try(log, "check", "-", "--state", state); !strings.Contains(out, "Would be blocked: 1") {
		t.Errorf("check: %s%s", out, errs)
	}
	if out, errs, _ := try(log, "guard", "--state", state, "-"); !strings.Contains(out, "PRACTICE 203.0.113.5") {
		t.Errorf("guard: %s%s", out, errs)
	}
	if out, errs, _ := try(log, "guard", "--state", state, "--allow", "203.0.113.5", "-"); strings.Contains(out, "PRACTICE 203.0.113.5") {
		t.Errorf("the allow list: %s%s", out, errs)
	}

	deny := filepath.Join(t.TempDir(), "deny.conf")
	if out, errs, _ := try(log, "guard", "--state", state, "--block", "nginx", "--nginx-file", deny, "-"); !strings.Contains(out, "BLOCKED  203.0.113.5") {
		t.Fatalf("live: %s%s", out, errs)
	}
	if out, _, _ := try("", "status", "--state", state); !strings.Contains(out, "203.0.113.5  until") {
		t.Errorf("status: %s", out)
	}
	if out, errs, code := try("", "unblock", "203.0.113.5", "--state", state, "--block", "nginx", "--nginx-file", deny); code != 0 {
		t.Errorf("unblock: %s%s", out, errs)
	}
	if out, _, _ := try("", "status", "--state", state); out != "Nobody is blocked.\n" {
		t.Errorf("status: %s", out)
	}
}

func TestMistakes(t *testing.T) {
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	state := filepath.Join(t.TempDir(), "guard.json")
	for _, args := range [][]string{
		{"nonsense"}, {"check"}, {"guard"}, {"check", "/no/such/file"}, {"guard", "--state", state, "/no/such/file"}, {"guard", "--state", state, "--block", "cloudflare", "-"},
		{"guard", "--state", state, "--ai", "anthropic", "-"}, {"guard", "--state", state, "--for", "1s", "-"}, {"guard", "--allow", "me", "-"}, {"unblock"},
	} {
		if out, errs, code := try("", args...); code == 0 || errs == "" {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
	if out, _, _ := try("just text\n", "check", "--state", state, "-"); !strings.Contains(out, "no request in it") {
		t.Errorf("a log without requests: %s", out)
	}
}
