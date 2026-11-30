package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSIEMLifecycleHelpAndInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--help"}, exitOK, "uninstall"},
		{[]string{"install", "--help"}, exitOK, "--scope"},
		{[]string{"remote"}, exitUsage, "usage:"},
		{[]string{"install", "unexpected"}, exitUsage, "usage:"},
		{[]string{"start", "--scope", "unknown"}, exitFailed, "scope"},
		{[]string{"status", "--db", "relative.db"}, exitFailed, "absolute SQLite"},
	} {
		var out, errout bytes.Buffer
		code := runSIEMLifecycle(tc.args, environment{stdout: &out, stderr: &errout})
		if code != tc.code || !strings.Contains(out.String()+errout.String(), tc.want) {
			t.Fatalf("%q: %d %s %s", tc.args, code, out.String(), errout.String())
		}
	}
}
