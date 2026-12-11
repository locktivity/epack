//go:build components

package collectorcmd

import (
	"strings"
	"testing"
)

// collect --frozen never downloads, so the help used to give CI advice that
// fails on every fresh runner.
func TestCollectHelp_PointsCIAtSyncLocked(t *testing.T) {
	long := newCollectCommand().Long
	if strings.Contains(long, "Use frozen mode in CI") {
		t.Errorf("collect help still recommends --frozen alone for CI:\n%s", long)
	}
	if !strings.Contains(long, "epack sync --locked && epack collect --frozen") {
		t.Errorf("collect help doesn't show the clean-machine CI command:\n%s", long)
	}
}
