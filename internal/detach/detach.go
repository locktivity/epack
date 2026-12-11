// Package detach provides background process management for CLI operations.
//
// This package handles the orchestration of detached/background operations,
// separating the application-level concerns (job tracking, process lifecycle)
// from the CLI presentation layer.
package detach

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/locktivity/epack/internal/jobs"
	"github.com/locktivity/epack/internal/procexec"
	"github.com/locktivity/epack/internal/project"
	"github.com/spf13/pflag"
)

// Options configures a detached operation.
type Options struct {
	// Command is the CLI command name (e.g., "push", "pull").
	Command string

	// Args are the command arguments (e.g., remote name, pack path).
	Args []string

	// Flags are additional flags to pass to the background command.
	// These should NOT include --detach (would cause infinite loop).
	Flags []string

	// WorkingDir is the working directory for the background process.
	// If empty, uses the current directory, so relative paths in Args and
	// Flags mean what they mean to the caller.
	WorkingDir string

	// JobsDir is the directory for job storage.
	// If empty, uses .epack/jobs under the project root, or under the
	// working directory outside a project.
	JobsDir string
}

// Result contains the result of spawning a detached process.
type Result struct {
	// JobID is the unique job identifier.
	JobID string

	// PID is the process ID of the background process.
	PID int

	// LogPath is the path to the job log file.
	LogPath string

	// Job is the created job record.
	Job *jobs.Job
}

// Spawn starts a background process for the given command.
//
//  1. Resolves the working directory and jobs storage location
//  2. Generates a unique job ID
//  3. Creates a log file and a job record for the background process
//  4. Spawns the background process with the given command/flags
//  5. Records the process ID in the job record
//
// The background process records its own result in the job record when it
// exits, since the caller usually exits right after Spawn: it takes the job
// from its environment at startup (jobs.ClaimDetachedJob) and records it at
// exit (jobs.RecordExit).
//
// The caller should ensure that --detach is NOT included in Flags
// to avoid infinite recursion.
func Spawn(opts Options) (*Result, error) {
	if opts.Command == "" {
		return nil, fmt.Errorf("command is required")
	}

	workDir, err := resolveWorkDir(opts.WorkingDir)
	if err != nil {
		return nil, err
	}
	jobsDir := resolveJobsDir(workDir, opts.JobsDir)
	mgr := jobs.NewManager(jobsDir)
	jobID := jobs.GenerateID()

	logFile, err := mgr.CreateLogFile(jobID)
	if err != nil {
		return nil, fmt.Errorf("creating log file: %w", err)
	}
	defer func() { _ = logFile.Close() }()
	bgCmd, cmdCancel, err := buildBackgroundCommand(workDir, jobsDir, jobID, opts, logFile)
	if err != nil {
		return nil, err
	}
	defer cmdCancel()

	// The record exists before the process starts, so the process always
	// has a record to finish.
	job, err := mgr.Create(jobID, opts.Command, opts.Args, 0)
	if err != nil {
		return nil, fmt.Errorf("creating job record: %w", err)
	}
	if err := bgCmd.start(); err != nil {
		err = fmt.Errorf("starting background process: %w", err)
		_ = mgr.Fail(jobID, 1, err.Error())
		return nil, err
	}
	job.PID = bgCmd.pid()
	if err := mgr.SetPID(jobID, job.PID); err != nil {
		return nil, fmt.Errorf("recording background process: %w", err)
	}

	return &Result{
		JobID:   jobID,
		PID:     job.PID,
		LogPath: job.LogPath,
		Job:     job,
	}, nil
}

func resolveWorkDir(workingDir string) (string, error) {
	if workingDir != "" {
		return workingDir, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolving working directory: %w", err)
	}
	return wd, nil
}

func resolveJobsDir(workDir, jobsDir string) string {
	if jobsDir != "" {
		return jobsDir
	}
	root, err := project.FindRoot(workDir)
	if err != nil {
		root = workDir
	}
	return filepath.Join(root, ".epack", "jobs")
}

type backgroundCommand struct {
	start func() error
	pid   func() int
}

func buildBackgroundCommand(workDir, jobsDir, jobID string, opts Options, logFile *os.File) (*backgroundCommand, context.CancelFunc, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, nil, fmt.Errorf("getting executable path: %w", err)
	}

	// Positional arguments go after "--" so one that starts with a dash
	// stays an argument.
	execArgs := []string{opts.Command}
	execArgs = append(execArgs, opts.Flags...)
	execArgs = append(execArgs, "--")
	execArgs = append(execArgs, opts.Args...)

	bgCmd, cmdCancel, err := procexec.CommandChecked(context.Background(), procexec.Spec{
		Path:             executable,
		Args:             execArgs,
		Dir:              workDir,
		Env:              append(os.Environ(), jobs.JobIDEnv+"="+jobID, jobs.JobsDirEnv+"="+jobsDir),
		Stdout:           logFile,
		Stderr:           logFile,
		EnforceDirPolicy: true,
		AllowedDirRoots:  []string{workDir},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("building background process command: %w", err)
	}
	return &backgroundCommand{
		start: bgCmd.Start,
		pid: func() int {
			if bgCmd.Process == nil {
				return 0
			}
			return bgCmd.Process.Pid
		},
	}, cmdCancel, nil
}

// ForwardFlags returns every flag set on the command line except --detach,
// as --name=value, so the background process runs with the options the
// person gave.
func ForwardFlags(flags *pflag.FlagSet) []string {
	var args []string
	flags.Visit(func(f *pflag.Flag) {
		if f.Name == "detach" {
			return
		}
		value := f.Value.String()
		if _, ok := f.Value.(pflag.SliceValue); ok {
			// A slice flag prints as [a,b]: the comma-separated list it parses.
			value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
		}
		args = append(args, "--"+f.Name+"="+value)
	})
	return args
}
