package output

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

// A spinner message that already ended in "..." got three more in pipes and
// CI logs.
func TestSpinner_NonTTYAddsDotsOnce(t *testing.T) {
	for _, ci := range []bool{false, true} {
		for _, message := range []string{"Building pack", "Building pack..."} {
			stdout := &bytes.Buffer{}
			w := New(stdout, &bytes.Buffer{}, Options{NoColor: true, CI: ci})

			w.StartSpinner(message).Stop()

			if got := regexp.MustCompile(`^\[\d\d:\d\d:\d\d\] `).ReplaceAllString(stdout.String(), ""); got != "Building pack...\n" {
				t.Errorf("ci=%v, StartSpinner(%q) printed %q, want %q", ci, message, got, "Building pack...\n")
			}
		}
	}
}

// Spinner and progress bar results had two spaces after the mark.
func TestSpinnerAndProgress_OneSpaceAfterTheMark(t *testing.T) {
	stamp := regexp.MustCompile(`\[\d\d:\d\d:\d\d\] `)
	finishers := map[string]struct {
		finish func(w *Writer)
		want   string
	}{
		"spinner success":          {func(w *Writer) { w.StartSpinner("Building pack").Success("Pack created") }, "[OK] Pack created\n"},
		"spinner fail":             {func(w *Writer) { w.StartSpinner("Signing pack").Fail("Signing failed") }, "[FAIL] Signing failed\n"},
		"spinner success, stopped": {func(w *Writer) { s := w.StartSpinner("Building pack"); s.Stop(); s.Success("Pack created") }, "[OK] Pack created\n"},
		"spinner fail, stopped":    {func(w *Writer) { s := w.StartSpinner("Signing pack"); s.Stop(); s.Fail("Signing failed") }, "[FAIL] Signing failed\n"},
		"progress done":            {func(w *Writer) { w.StartProgress("Uploading", 10).Done("Uploaded") }, "[OK] Uploaded\n"},
		"progress fail":            {func(w *Writer) { w.StartProgress("Uploading", 10).Fail("Upload failed") }, "[FAIL] Upload failed\n"},
	}
	for name, f := range finishers {
		for _, mode := range []string{"plain", "ci", "tty"} {
			stdout := &bytes.Buffer{}
			w := New(stdout, &bytes.Buffer{}, Options{NoColor: true, CI: mode == "ci"})
			w.isTTY = mode == "tty"

			f.finish(w)

			got := stdout.String()
			if mode == "ci" {
				got = stamp.ReplaceAllString(got, "")
			}
			if !strings.HasSuffix(got, f.want) {
				t.Errorf("%s (%s) printed %q, want it to end in %q", name, mode, got, f.want)
			}
		}
	}
}
