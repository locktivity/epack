package runflow

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/component/config"
	"github.com/locktivity/epack/internal/component/sync"
	"github.com/locktivity/epack/internal/testutil/testhome"
	"github.com/locktivity/epack/internal/trustedpublishers"
	"github.com/locktivity/epack/pack"
	"github.com/locktivity/epack/sign"
)

// packPathProject lays out a project whose collector, tool, and remote
// adapter are local scripts. The tool appends the pack path it is given to
// toolLog. The adapter fails, so the push stage stops right after it has
// opened and verified the pack. It leaves the test in dir.
func packPathProject(t *testing.T) (dir, toolLog, keyPath string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	toolLog = filepath.Join(dir, "tool.log")
	scripts := map[string]string{
		"collector": "#!/bin/sh\necho '{\"status\":\"ok\"}'\n",
		"tool": "#!/bin/sh\n" +
			"if [ \"$1\" = \"--capabilities\" ]; then\n" +
			"  echo '{\"name\":\"record\",\"version\":\"1.0.0\",\"protocol_version\":1,\"requires_pack\":true}'\n" +
			"  exit 0\n" +
			"fi\n" +
			"printf '%s\\n' \"$1\" >> '" + toolLog + "'\n",
		"adapter": "#!/bin/sh\nexit 1\n",
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	yaml := "stream: acme/prod\n" +
		"collectors:\n  probe:\n    binary: " + filepath.Join(bin, "collector") + "\n" +
		"tools:\n  record:\n    binary: " + filepath.Join(bin, "tool") + "\n" +
		"remotes:\n  origin:\n    binary: " + filepath.Join(bin, "adapter") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "epack.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(filepath.Join(dir, "epack.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sync.NewLocker(dir).Lock(context.Background(), cfg, sync.LockOpts{}); err != nil {
		t.Fatalf("Lock: %v", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, toolLog, keyPath
}

// A run given an existing folder used to build the pack inside it and then
// hand the folder itself to the tools, the signer, and the push.
func TestRun_LaterStagesUseThePackCollectWrote(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses shell scripts")
	}
	tests := []struct {
		name   string
		output func(dir string) string
		inside string
	}{
		{name: "existing folder", output: func(dir string) string { return filepath.Join(dir, "packs") }, inside: "packs"},
		{name: "file path", output: func(dir string) string { return filepath.Join(dir, "packs", "release.epack") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testhome.Isolate(t)
			t.Setenv(trustedpublishers.EnvVar, "")
			t.Setenv(PipelineIDEnvVar, "")
			oldWd, _ := os.Getwd()
			defer func() { _ = os.Chdir(oldWd) }()

			dir, toolLog, keyPath := packPathProject(t)
			if err := os.Mkdir(filepath.Join(dir, "packs"), 0o755); err != nil {
				t.Fatal(err)
			}
			output := tt.output(dir)

			var steps []string
			result, err := Run(context.Background(), Options{
				WorkDir:         dir,
				PackPath:        output,
				NonInteractive:  true,
				SkipSecretStore: true,
				Sign:            sign.SignPackOptions{KeyPath: keyPath, SkipTlog: true},
				// The progress heartbeat writes from its own goroutine.
				Stdout:     io.Discard,
				Stderr:     io.Discard,
				ToolOutput: discardOutput{},
				OnStep: func(step string, started bool) {
					if !started {
						steps = append(steps, step)
					}
				},
			})

			var stageErr *StageError
			if !errors.As(err, &stageErr) || stageErr.Stage != StagePush {
				t.Fatalf("Run = %v, want the push stage to fail at the adapter", err)
			}
			want := output
			if tt.inside != "" {
				want = result.Collect.PackPath
				if filepath.Dir(want) != filepath.Join(dir, tt.inside) || !strings.HasSuffix(want, ".epack") {
					t.Fatalf("collect wrote %s, want a pack inside %s", want, tt.inside)
				}
			}
			if result.PackPath != want {
				t.Errorf("Result.PackPath = %s, want %s", result.PackPath, want)
			}
			logged, _ := os.ReadFile(toolLog)
			if got := strings.TrimSpace(string(logged)); got != want {
				t.Errorf("tool got %q, want %s", got, want)
			}
			if !result.Signed {
				t.Error("the sign stage did not finish")
			}
			p, err := pack.Open(want)
			if err != nil {
				t.Fatalf("opening the pack: %v", err)
			}
			defer func() { _ = p.Close() }()
			if len(p.ListAttestations()) != 1 {
				t.Errorf("pack has %d signatures, want 1", len(p.ListAttestations()))
			}
			if !slices.Contains(steps, "Verifying pack integrity") {
				t.Errorf("push never verified the pack; finished steps: %v", steps)
			}
		})
	}
}

type discardOutput struct{}

func (discardOutput) Stderr() interface{ Write([]byte) (int, error) } { return io.Discard }
