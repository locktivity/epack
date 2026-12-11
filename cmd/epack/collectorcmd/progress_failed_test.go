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

// The terminal's last line said "Collected evidence" even when collection
// failed.
func TestStartCollectionProgress_TTYSaysCollectionFailed(t *testing.T) {
	var stdout bytes.Buffer
	out := output.New(&stdout, io.Discard, output.Options{NoColor: true})

	p := startCollectionProgress(context.Background(), out, false, progressModeTTY)
	p.OnCollectorEvent(collector.CollectorEvent{Type: collector.CollectorEventStart, Collector: "aws"})
	p.OnCollectorEvent(collector.CollectorEvent{Type: collector.CollectorEventFinish, Collector: "aws", Duration: 2 * time.Second})
	p.Done(false)

	got := stdout.String()
	if !strings.Contains(got, "\n[FAIL] Collection failed after ") {
		t.Errorf("output does not end on a failed collection:\n%s", got)
	}
	if strings.Contains(got, "Collected evidence") {
		t.Errorf("a failed collection says it collected evidence:\n%s", got)
	}
}

func TestStartCollectionProgress_TTYSaysCollectedEvidenceWhenItSucceeds(t *testing.T) {
	var stdout bytes.Buffer
	out := output.New(&stdout, io.Discard, output.Options{NoColor: true})

	p := startCollectionProgress(context.Background(), out, false, progressModeTTY)
	p.OnCollectorEvent(collector.CollectorEvent{Type: collector.CollectorEventStart, Collector: "github"})
	p.OnCollectorEvent(collector.CollectorEvent{Type: collector.CollectorEventFinish, Collector: "github", Success: true, Duration: time.Second})
	p.Done(true)

	if got := stdout.String(); !strings.Contains(got, "\n[OK] Collected evidence in ") {
		t.Errorf("output does not end on collected evidence:\n%s", got)
	}
}
