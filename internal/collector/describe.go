package collector

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"time"

	collectorexec "github.com/locktivity/epack/internal/collector/exec"
	"github.com/locktivity/epack/internal/component/config"
	"github.com/locktivity/epack/internal/platform"
)

// describeTimeout is the time limit for a --describe run, which makes no
// network calls.
const describeTimeout = 30 * time.Second

// Describe runs the locked binary of the named collector with --describe
// and returns what it prints. The binary is verified the same way as for a
// collection run, and it gets no config and no secrets.
func (r *Runner) Describe(ctx context.Context, cfg *config.JobConfig, name string, opts RunOptions) ([]byte, error) {
	cc, ok := cfg.Collectors[name]
	if !ok {
		return nil, fmt.Errorf("collector %q is not in the config", name)
	}
	lf, err := r.loadLockfile(cfg, opts)
	if err != nil {
		return nil, err
	}
	execPath, cleanup, err := r.verifiedExecPath(name, cc, lf, platform.Key(runtime.GOOS, runtime.GOARCH), opts)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	result := collectorexec.Run(ctx, collectorexec.Invocation{
		ExecPath: execPath,
		Args:     []string{"--describe"},
		Env: collectorexec.EnvInput{
			BaseEnv:             os.Environ(),
			Name:                name,
			Getenv:              opts.getenv(),
			InsecureInheritPath: opts.Unsafe.InheritPath,
		},
		Timeout: describeTimeout,
	})
	if result.Err != nil {
		return nil, fmt.Errorf("collector %q --describe: %w", name, result.Err)
	}
	return result.Stdout, nil
}
