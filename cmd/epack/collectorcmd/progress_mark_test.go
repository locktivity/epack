//go:build components

package collectorcmd

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/internal/collector"
)

// The collector done and failed lines had two spaces after the mark.
func TestStartCollectionProgress_TTYOneSpaceAfterTheMark(t *testing.T) {
	var stdout bytes.Buffer
	out := output.New(&stdout, io.Discard, output.Options{NoColor: true})

	p := startCollectionProgress(context.Background(), out, false, progressModeTTY)
	p.OnCollectorEvent(collector.CollectorEvent{Type: collector.CollectorEventStart, Collector: "github"})
	p.OnCollectorEvent(collector.CollectorEvent{Type: collector.CollectorEventFinish, Collector: "github", Success: true, Duration: 18 * time.Second})
	p.OnCollectorEvent(collector.CollectorEvent{Type: collector.CollectorEventStart, Collector: "aws"})
	p.OnCollectorEvent(collector.CollectorEvent{Type: collector.CollectorEventFinish, Collector: "aws", Duration: 2 * time.Second})
	p.Done(false)

	got := stdout.String()
	for _, want := range []string{"\n[OK] github done (18.0s)\n", "\n[FAIL] aws failed (2.0s)\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("output is missing %q:\n%s", want, got)
		}
	}
}
