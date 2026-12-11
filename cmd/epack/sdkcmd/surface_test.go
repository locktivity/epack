//go:build components

package sdkcmd

import (
	"strings"
	"testing"
)

func TestSurfaceWriteAndCheckHelpNameTheCoverageReference(t *testing.T) {
	cmd := newSurfaceCommand()
	for _, name := range []string{"write", "check"} {
		if usage := cmd.Flags().Lookup(name).Usage; !strings.Contains(usage, "coverage reference") {
			t.Errorf("--%s help = %q, want it to name the coverage reference", name, usage)
		}
	}
}
