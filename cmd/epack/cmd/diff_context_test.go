package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/cli/exitmap"
	"github.com/locktivity/epack/internal/cli/output"
)

// diffContextPacks builds two packs whose notes.txt has the lines a to t,
// with c and r changed to upper case in the second.
func diffContextPacks(t *testing.T) (string, string) {
	t.Helper()
	letters := strings.Split("abcdefghijklmnopqrst", "")
	old := strings.Join(letters, "\n") + "\n"
	letters[2], letters[17] = "C", "R"
	updated := strings.Join(letters, "\n") + "\n"
	return createTestPack(t, "acme/prod", map[string][]byte{"artifacts/notes.txt": []byte(old)}),
		createTestPack(t, "acme/prod", map[string][]byte{"artifacts/notes.txt": []byte(updated)})
}

// runDiffContext returns the text diff body, after the artifact header.
func runDiffContext(t *testing.T, pack1, pack2 string, context int) (string, error) {
	t.Helper()
	var stdout bytes.Buffer
	out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true})
	diffArtifact, diffContext = "artifacts/notes.txt", context
	defer func() { diffArtifact, diffContext = "", 3 }()

	err := runDiff(nil, []string{pack1, pack2})
	_, body, _ := strings.Cut(stdout.String(), "\n\n")
	return body, err
}

// diff -C used to be accepted and ignored: every line was printed.
func TestDiffArtifact_ContextLimitsTextDiff(t *testing.T) {
	pack1, pack2 := diffContextPacks(t)

	tests := []struct {
		context int
		want    string
	}{
		{0, "- c\n+ C\n...\n- r\n+ R\n"},
		{1, "  b\n- c\n+ C\n  d\n...\n  q\n- r\n+ R\n  s\n"},
		{3, "  a\n  b\n- c\n+ C\n  d\n  e\n  f\n...\n  o\n  p\n  q\n- r\n+ R\n  s\n  t\n"},
		{6, "  a\n  b\n- c\n+ C\n  d\n  e\n  f\n  g\n  h\n  i\n...\n" +
			"  l\n  m\n  n\n  o\n  p\n  q\n- r\n+ R\n  s\n  t\n"},
		// Hunks that meet print as one, with no separator.
		{7, "  a\n  b\n- c\n+ C\n  d\n  e\n  f\n  g\n  h\n  i\n  j\n  k\n" +
			"  l\n  m\n  n\n  o\n  p\n  q\n- r\n+ R\n  s\n  t\n"},
	}

	for _, tt := range tests {
		got, err := runDiffContext(t, pack1, pack2, tt.context)
		if err != nil {
			t.Fatalf("-C %d: %v", tt.context, err)
		}
		if got != tt.want {
			t.Errorf("-C %d printed:\n%s\nwant:\n%s", tt.context, got, tt.want)
		}
	}
}

func TestDiffArtifact_NegativeContextFails(t *testing.T) {
	pack1, pack2 := diffContextPacks(t)

	_, err := runDiffContext(t, pack1, pack2, -1)

	if msg, code := exitmap.ToExit(err); code == 0 || !strings.Contains(msg, "--context") {
		t.Errorf("exit = %d, %q; want an error naming --context", code, msg)
	}
}

// --json lists every line whatever -C says.
func TestDiffArtifact_JSONIgnoresContext(t *testing.T) {
	pack1, pack2 := diffContextPacks(t)
	diffContext = 0
	defer func() { diffContext = 3 }()

	got, err := runDiffArtifactJSON(t, pack1, pack2, "artifacts/notes.txt")
	if err != nil {
		t.Fatalf("runDiff --json: %v", err)
	}
	if lines, _ := got["lines"].([]any); len(lines) != 22 {
		t.Errorf("--json lines = %d, want all 22", len(lines))
	}
}
