package runner

import (
	"strings"
	"testing"
)

func TestEnvExportsUsesSingleQuotes(t *testing.T) {
	raw := "FOO=$(id)\nBAR=`uname`\nQUOTED=it's$HOME\n"
	lines, err := envExports(raw)
	if err != nil {
		t.Fatalf("envExports returned error: %v", err)
	}
	want := []string{
		"export FOO='$(id)'",
		"export BAR='`uname`'",
		"export QUOTED='it'\\''s$HOME'",
	}
	if len(lines) != len(want) {
		t.Fatalf("got %d lines (%v), want %d (%v)", len(lines), lines, len(want), want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("line %d = %q, want %q", i, lines[i], want[i])
		}
	}
}

func TestFlattenJSONExportsUsesSingleQuotes(t *testing.T) {
	raw := `{"secret":"$(whoami)","arr":["` + "`id`" + `","a'b"]}`
	lines, err := envExports(raw)
	if err != nil {
		t.Fatalf("envExports returned error: %v", err)
	}
	for _, line := range lines {
		if strings.Contains(line, `="`) {
			t.Errorf("expected single-quoted bash export, got %q", line)
		}
	}
}

func TestEmitGitCredentialsDoesNotLeakSecretInError(t *testing.T) {
	for _, bad := range []string{
		"https://user:super-secret-pass@:invalid",
		"https://user:super-secret-pass@/path-only",
	} {
		err := emitGitCredentials(bad, false)
		if err == nil {
			t.Fatalf("expected error for malformed credential URL %q", bad)
		}
		if strings.Contains(err.Error(), "super-secret-pass") {
			t.Errorf("error message leaked credential material: %v", err)
		}
	}
}
