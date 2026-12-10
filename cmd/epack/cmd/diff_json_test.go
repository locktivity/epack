package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/locktivity/epack/errors"
	"github.com/locktivity/epack/internal/cli/exitmap"
	"github.com/locktivity/epack/internal/cli/output"
	"github.com/locktivity/epack/pack"
)

// diff used to exit 1 for a file that isn't a pack, while inspect, list and
// extract exit 2.
func TestDiff_UnopenablePackExitsMalformed(t *testing.T) {
	good := createTestPack(t, "acme/prod", map[string][]byte{"artifacts/okta.json": []byte(`{}`)})
	notAPack := filepath.Join(t.TempDir(), "bad.epack")
	if err := os.WriteFile(notAPack, []byte("not a zip\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string][]string{
		"first":  {notAPack, good},
		"second": {good, notAPack},
	} {
		t.Run(name, func(t *testing.T) {
			out = output.New(&bytes.Buffer{}, &bytes.Buffer{}, output.Options{NoColor: true})
			msg, code := exitmap.ToExit(runDiff(nil, args))
			if code != ExitMalformedPack || !strings.Contains(msg, "failed to open pack") {
				t.Errorf("exit = %d, %q; want %d, failed to open pack", code, msg, ExitMalformedPack)
			}
		})
	}
}

func runDiffArtifactJSON(t *testing.T, pack1, pack2, artifact string) (map[string]any, error) {
	t.Helper()
	var stdout bytes.Buffer
	out = output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true, JSON: true})
	diffArtifact = artifact
	defer func() { diffArtifact = "" }()

	err := runDiff(nil, []string{pack1, pack2})
	var got map[string]any
	if jsonErr := json.Unmarshal(stdout.Bytes(), &got); jsonErr != nil {
		t.Fatalf("stdout is not one JSON object (%v):\n%s", jsonErr, stdout.String())
	}
	return got, err
}

// diff --artifact --json used to print the human text diff.
func TestDiffArtifact_JSON(t *testing.T) {
	old := createTestPack(t, "acme/prod", map[string][]byte{
		"artifacts/okta.json": []byte(`{"users": 12, "mfa": true}`),
		"artifacts/notes.txt": []byte("one\ntwo\n"),
		"artifacts/same.txt":  []byte("same\n"),
		"artifacts/gone.txt":  []byte("gone\n"),
	})
	updated := createTestPack(t, "acme/prod", map[string][]byte{
		"artifacts/okta.json": []byte(`{"users": 13, "sso": null}`),
		"artifacts/notes.txt": []byte("one\nthree\n"),
		"artifacts/same.txt":  []byte("same\n"),
		"artifacts/new.txt":   []byte("new\n"),
	})

	tests := []struct {
		artifact string
		want     map[string]any
	}{
		{
			artifact: "artifacts/okta.json",
			want: map[string]any{
				"status":  "different",
				"is_json": true,
				"changes": []any{
					map[string]any{"type": "removed", "path": "mfa", "old_value": true},
					map[string]any{"type": "added", "path": "sso", "new_value": nil},
					map[string]any{"type": "changed", "path": "users", "old_value": float64(12), "new_value": float64(13)},
				},
			},
		},
		{
			artifact: "artifacts/notes.txt",
			want: map[string]any{
				"status":  "different",
				"is_json": false,
				"lines": []any{
					map[string]any{"type": "equal", "line": "one"},
					map[string]any{"type": "removed", "line": "two"},
					map[string]any{"type": "added", "line": "three"},
				},
			},
		},
		{artifact: "artifacts/same.txt", want: map[string]any{"status": "identical", "is_json": false}},
		{artifact: "artifacts/gone.txt", want: map[string]any{"status": "only_in_pack1", "is_json": false}},
		{artifact: "artifacts/new.txt", want: map[string]any{"status": "only_in_pack2", "is_json": false}},
	}
	for _, tt := range tests {
		t.Run(tt.artifact, func(t *testing.T) {
			got, err := runDiffArtifactJSON(t, old, updated, tt.artifact)
			if err != nil {
				t.Fatalf("runDiff: %v", err)
			}
			if got["artifact"] != tt.artifact {
				t.Errorf("artifact = %v, want %s", got["artifact"], tt.artifact)
			}
			for _, side := range []struct{ key, path string }{{"pack1", old}, {"pack2", updated}} {
				info, _ := got[side.key].(map[string]any)
				if info["path"] != side.path || info["stream"] != "acme/prod" || !strings.HasPrefix(info["pack_digest"].(string), "sha256:") {
					t.Errorf("%s = %v, want path %s, stream and digest", side.key, got[side.key], side.path)
				}
			}
			delete(got, "artifact")
			delete(got, "pack1")
			delete(got, "pack2")
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %#v\nwant %#v", got, tt.want)
			}
		})
	}
}

func TestDiffArtifact_JSONNotFoundStillFails(t *testing.T) {
	p := createTestPack(t, "acme/prod", map[string][]byte{"artifacts/okta.json": []byte(`{}`)})

	got, err := runDiffArtifactJSON(t, p, p, "artifacts/missing.json")

	if got["status"] != "not_found" {
		t.Errorf("status = %v, want not_found", got["status"])
	}
	if _, code := exitmap.ToExit(err); code == 0 {
		t.Error("exit 0 for an artifact in neither pack")
	}
}

// runDiff checks both packs first, so the artifact-level integrity status
// shows up only when diffSingleArtifact is reached with a tampered pack.
func TestDiffSingleArtifact_JSONReportsIntegrityError(t *testing.T) {
	good, tampered := diffIntegrityFixtures(t)
	p1, err := pack.Open(good)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p1.Close() }()
	p2, err := pack.Open(tampered)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p2.Close() }()

	var stdout bytes.Buffer
	w := output.New(&stdout, &bytes.Buffer{}, output.Options{NoColor: true, JSON: true})
	err = diffSingleArtifact(w, p1, p2, good, tampered, "artifacts/okta.json")

	if code := errors.CodeOf(err); code != errors.DigestMismatch {
		t.Errorf("error code = %q, want %q", code, errors.DigestMismatch)
	}
	var got struct {
		Status         string `json:"status"`
		IntegrityError struct {
			Pack string `json:"pack"`
			Path string `json:"path"`
			Code string `json:"code"`
		} `json:"integrity_error"`
	}
	if jsonErr := json.Unmarshal(stdout.Bytes(), &got); jsonErr != nil {
		t.Fatalf("stdout is not JSON (%v):\n%s", jsonErr, stdout.String())
	}
	if got.Status != "integrity_error" || got.IntegrityError.Pack != "pack2" || got.IntegrityError.Path != tampered || got.IntegrityError.Code != string(errors.DigestMismatch) {
		t.Errorf("got %+v, want integrity_error naming pack2 %s with digest_mismatch", got, tampered)
	}
}
