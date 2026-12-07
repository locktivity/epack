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

// describeTimeout bounds a --describe run, which reads nothing from the
// network.
const describeTimeout = 30 * time.Second

// Describe runs the named collector's locked binary with --describe and
// returns the manifest it prints. The binary is resolved and verified
// against the lockfile's digest as a collection run's is, and runs with no
// config and no secrets.
func (r *Runner) Describe(ctx context.Context, cfg *config.JobConfig, name string, opts RunOptions) ([]byte, error) {
	cc, ok := cfg.Collectors[name]
	if !ok {
		return nil, fmt.Errorf("collector %q is not in the config", name)
	}
	lf, err := r.loadLockfile(cfg, opts)
	if err != nil {
		return nil, err
	}
	binaryPath, err := r.resolveBinaryPath(name, cc, lf)
	if err != nil {
		return nil, err
	}
	dinfo := r.getExpectedDigest(name, lf, platform.Key(runtime.GOOS, runtime.GOARCH), opts)
	if err := validateCollectorDigestPolicy(name, dinfo, opts); err != nil {
		return nil, err
	}
	if err := r.checkInsecureMarker(name, binaryPath, opts); err != nil {
		return nil, err
	}
	execPath, cleanup, err := resolveCollectorExecPath(name, binaryPath, cc, dinfo, opts)
	if err != nil {
		return nil, err
	}
	if cleanup != nil {
		defer cleanup()
	}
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
