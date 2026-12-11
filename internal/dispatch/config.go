package dispatch

import (
	"fmt"
	"path/filepath"

	"github.com/locktivity/epack/internal/component/config"
	"github.com/locktivity/epack/internal/component/lockfile"
	"github.com/locktivity/epack/internal/project"
)

// configLoadError tells "no epack.yaml" and "tool not in epack.yaml" apart
// from parse and validation errors, so each gets its own message.
type configLoadError struct {
	notFound      bool // no epack.yaml above the working directory
	notConfigured bool // epack.yaml exists but has no entry for the tool
	err           error
}

func (e *configLoadError) Error() string {
	return e.err.Error()
}

// loadToolConfig attempts to load epack.yaml and lockfile, returning tool config if found.
// Searches upward from workDir to find project root (directory containing epack.yaml).
// Returns a *configLoadError with notFound=true if epack.yaml doesn't exist, or
// notConfigured=true if it has no entry for the tool.
// Returns other errors for parse/validation failures.
func loadToolConfig(workDir, toolName string) (*config.JobConfig, config.ToolConfig, *lockfile.LockFile, string, error) {
	// Search upward for epack.yaml
	projectRoot, err := project.FindRoot(workDir)
	if err != nil {
		return nil, config.ToolConfig{}, nil, "", &configLoadError{notFound: true, err: err}
	}

	configPath := filepath.Join(projectRoot, "epack.yaml")
	lockfilePath := filepath.Join(projectRoot, lockfile.FileName)

	cfg, err := config.Load(configPath)
	if err != nil {
		// Config file exists but failed to parse - this is a real error
		return nil, config.ToolConfig{}, nil, "", &configLoadError{err: fmt.Errorf("loading config: %w", err)}
	}

	toolCfg, ok := cfg.Tools[toolName]
	if !ok {
		return nil, config.ToolConfig{}, nil, "", &configLoadError{
			notConfigured: true,
			err:           fmt.Errorf("tool %q is not configured in %s", toolName, configPath),
		}
	}

	lf, err := lockfile.Load(lockfilePath)
	if err != nil {
		// Lockfile missing or invalid - this is a real error for configured tools
		return nil, config.ToolConfig{}, nil, "", &configLoadError{err: fmt.Errorf("loading lockfile: %w", err)}
	}

	return cfg, toolCfg, lf, projectRoot, nil
}
