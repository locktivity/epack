//go:build components

package contextcmd

import (
	"bytes"
	"testing"
)

func TestBuild_RefusesArguments(t *testing.T) {
	cmd := NewCommand()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"build", "foo", "bar"})
	if err := cmd.Execute(); err == nil {
		t.Fatalf("epack context build foo bar succeeded and printed %q, want an error", buf.String())
	}
}
