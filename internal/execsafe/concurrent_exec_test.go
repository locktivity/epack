package execsafe

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/locktivity/epack/internal/digest"
)

// Collectors run side by side, each from its own verified copy. A copy still
// open for writing while another run forked made running it fail with "text
// file busy" on Linux.
func TestVerifiedBinaryFD_ConcurrentRunsExecTheirCopies(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("verified binary execution fails closed on windows")
	}
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("TMPDIR", t.TempDir())

	content := []byte("#!/bin/sh\nexit 0\n")
	binaryPath := filepath.Join(t.TempDir(), "collector")
	if err := os.WriteFile(binaryPath, content, 0o755); err != nil {
		t.Fatal(err)
	}
	want := digest.FromBytes(content).String()

	const workers, runs = 8, 40
	errs := make(chan error, workers*runs)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range runs {
				execPath, cleanup, err := VerifiedBinaryFD(binaryPath, want)
				if err != nil {
					errs <- err
					return
				}
				err = exec.Command(execPath).Run()
				cleanup()
				if err != nil {
					errs <- err
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
