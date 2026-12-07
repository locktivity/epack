// Package exec provides process execution utilities for collectors.
// This package isolates subprocess management, environment handling,
// and output sanitization from collector workflow orchestration.
package exec

import (
	"bytes"
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/locktivity/epack/errors"
	"github.com/locktivity/epack/internal/execsafe"
	"github.com/locktivity/epack/internal/exitcode"
	"github.com/locktivity/epack/internal/limits"
	"github.com/locktivity/epack/internal/procexec"
	"github.com/locktivity/epack/internal/redact"
	"github.com/locktivity/epack/internal/version"
)

// CollectorProtocolVersion is the current version of the collector protocol.
// This is passed to collectors via EPACK_PROTOCOL_VERSION env var.
const CollectorProtocolVersion = 1

// maxStderrLen is the maximum length of stderr to include in error messages.
const maxStderrLen = 500

// ProgressMessage represents a progress update from a component.
type ProgressMessage struct {
	Type            string `json:"type"`
	ProtocolVersion int    `json:"protocol_version"`
	Kind            string `json:"kind"` // "status", "progress", or "failure"
	Message         string `json:"message"`
	Current         int64  `json:"current,omitempty"`
	Total           int64  `json:"total,omitempty"`

	// For kind="failure": the failing collector's code and whose move it is.
	Code       string `json:"code,omitempty"`
	Owner      string `json:"owner,omitempty"`
	VendorCode string `json:"vendor_code,omitempty"`
}

// EnvInput configures collector environment construction.
type EnvInput struct {
	BaseEnv []string

	// Name is exposed to the collector as EPACK_COLLECTOR_NAME.
	Name string

	// ConfigPath is exposed as EPACK_COLLECTOR_CONFIG when present.
	ConfigPath string

	// OutputDir is exposed as EPACK_COLLECTOR_OUTPUT_DIR when present.
	OutputDir string

	// Secrets lists explicit env var names to pass through.
	Secrets []string

	// ManagedEnv is the trusted env bundle resolved by the runtime.
	ManagedEnv map[string]string

	// Getenv reads ambient environment variables like EPACK_IDENTITY.
	Getenv func(string) string

	// InsecureInheritPath allows inheriting PATH from the environment.
	InsecureInheritPath bool

	// RunID is exposed as EPACK_RUN_ID when present.
	RunID string

	// Deadline is exposed as EPACK_DEADLINE when set: the time the runner
	// will stop the collector. Run sets it from the timeout.
	Deadline time.Time
}

// Invocation is a prepared collector execution request.
type Invocation struct {
	ExecPath string
	// Args are the arguments the collector runs with, such as --describe.
	// A collection run passes none.
	Args []string
	// Env describes the collector's environment. Run builds it and takes the
	// secret values it carries, to replace them in reported stderr.
	Env EnvInput

	// Timeout for collector execution. 0 uses DefaultCollectorTimeout.
	Timeout time.Duration

	// OnProgress is called for each progress message parsed from stdout.
	// If nil, progress messages are silently discarded.
	OnProgress func(ProgressMessage)
}

// RunResult contains the result of executing a collector process.
type RunResult struct {
	Stdout []byte
	Err    error
}

// ExitError reports a collector that exited with a non-zero code, or -1 when
// a signal ended it. Stderr is already sanitized.
type ExitError struct {
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("collector exited with code %d: %s", e.Code, e.Stderr)
}

// streamingStdoutWriter intercepts stdout, parses progress messages, and collects
// the final result. Progress messages are forwarded via callback; the result
// message is accumulated in the result buffer.
type streamingStdoutWriter struct {
	callback func(ProgressMessage)
	result   bytes.Buffer // Accumulates the final result (non-progress) output
	partial  bytes.Buffer // Partial line awaiting newline
	mu       sync.Mutex
}

func newStreamingStdoutWriter(callback func(ProgressMessage)) *streamingStdoutWriter {
	return &streamingStdoutWriter{callback: callback}
}

func (s *streamingStdoutWriter) Write(p []byte) (n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Process incoming bytes looking for complete lines
	s.partial.Write(p)

	for {
		line, err := s.partial.ReadBytes('\n')
		if err != nil {
			// No complete line yet - put the partial back
			s.partial.Reset()
			s.partial.Write(line)
			break
		}

		// Complete line - check if it's a progress message
		trimmed := bytes.TrimSpace(line)
		if msg, ok := parseProgressLine(trimmed); ok {
			// It's a progress message - forward to callback
			if s.callback != nil {
				s.callback(msg)
			}
		} else {
			// Not a progress message - accumulate as result
			s.result.Write(line)
		}
	}

	return len(p), nil
}

// Result returns the accumulated non-progress output.
func (s *streamingStdoutWriter) Result() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Include any remaining partial line in result
	if s.partial.Len() > 0 {
		s.result.Write(s.partial.Bytes())
		s.partial.Reset()
	}

	return s.result.Bytes()
}

// parseProgressLine attempts to parse a line as a progress message.
// Returns false if the line is not a valid progress JSON.
func parseProgressLine(line []byte) (ProgressMessage, bool) {
	// Quick check: must start with { to be JSON
	if len(line) == 0 || line[0] != '{' {
		return ProgressMessage{}, false
	}

	var msg ProgressMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		return ProgressMessage{}, false
	}

	// Verify it's a progress message (not a result or other JSON)
	if msg.Type != "epack_progress" {
		return ProgressMessage{}, false
	}

	return msg, true
}

// Run executes a prepared collector invocation and returns its output.
//
// SECURITY: Invocation.ExecPath must be a verified path from execsafe.VerifiedBinaryFD
// or an explicitly opted-in unverified path. This function does not perform
// verification - callers must verify before calling.
//
// The function:
//   - Executes with timeout and output limits
//   - Streams stdout to parse progress messages in real-time
//   - Sanitizes stderr before returning errors
func Run(ctx context.Context, inv Invocation) RunResult {
	// Apply timeout to prevent DoS from collectors that hang
	timeout := inv.Timeout
	if timeout == 0 {
		timeout = limits.DefaultCollectorTimeout
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if inv.Env.Deadline.IsZero() {
		inv.Env.Deadline, _ = execCtx.Deadline()
	}

	// Execute collector
	// Use streaming writer for stdout to parse progress messages in real-time
	streamingStdout := newStreamingStdoutWriter(inv.OnProgress)
	stdoutWriter := limits.NewLimitedWriter(streamingStdout, limits.CollectorOutput.Bytes())

	// Capture stderr with size limit to prevent memory exhaustion
	var stderr bytes.Buffer
	stderrWriter := limits.NewLimitedWriter(&stderr, limits.CollectorOutput.Bytes())

	err := procexec.Run(execCtx, procexec.Spec{
		Path:                inv.ExecPath,
		Args:                inv.Args,
		Env:                 BuildEnv(inv.Env),
		Stdout:              stdoutWriter,
		Stderr:              stderrWriter,
		IsolateProcessGroup: true,
	})
	if err != nil {
		// Check if this was a timeout
		if execCtx.Err() == context.DeadlineExceeded {
			return RunResult{
				Err: errors.WithHint(errors.Timeout, exitcode.Timeout,
					fmt.Sprintf("collector %q timed out after %s", inv.Env.Name, timeout),
					"Increase timeout or check collector for hanging operations", nil),
			}
		}
		if stderrors.Is(err, procexec.ErrWaitDelay) {
			return RunResult{Err: fmt.Errorf("collector %q exited but a process it started still holds its output open; collectors must not leave background processes behind", inv.Env.Name)}
		}
		var exitErr interface{ ExitCode() int }
		if stderrors.As(err, &exitErr) {
			// SECURITY: Sanitize stderr before including in error messages.
			sanitized := SanitizeStderr(stderr.String(), secretValues(inv.Env)...)
			return RunResult{
				Err: &ExitError{Code: exitErr.ExitCode(), Stderr: sanitized},
			}
		}
		return RunResult{
			Err: fmt.Errorf("executing collector: %w", err),
		}
	}

	return RunResult{
		Stdout: streamingStdout.Result(),
	}
}

// BuildEnv constructs the environment for collector execution.
//
// SECURITY: Uses BuildRestrictedEnvSafe to strip proxy credentials.
// Collectors are untrusted code and should not receive credentials
// embedded in proxy URLs.
func BuildEnv(input EnvInput) []string {
	getenv := input.getenv()
	env := execsafe.BuildRestrictedEnvSafe(input.BaseEnv, input.InsecureInheritPath)

	// Add protocol environment variables
	env = append(env,
		fmt.Sprintf("EPACK_COLLECTOR_NAME=%s", input.Name),
		fmt.Sprintf("EPACK_PROTOCOL_VERSION=%d", CollectorProtocolVersion),
		"EPACK_WRAPPER_VERSION="+version.Version,
	)

	// Add config file path if config exists
	if input.ConfigPath != "" {
		env = append(env, "EPACK_COLLECTOR_CONFIG="+input.ConfigPath)
	}

	if input.OutputDir != "" {
		env = append(env, "EPACK_COLLECTOR_OUTPUT_DIR="+input.OutputDir)
	}

	if input.RunID != "" {
		env = append(env, "EPACK_RUN_ID="+input.RunID)
	}
	if !input.Deadline.IsZero() {
		env = append(env, "EPACK_DEADLINE="+input.Deadline.UTC().Format(time.RFC3339Nano))
	}

	// Pass through EPACK_IDENTITY if set (for authenticated/CI contexts)
	if identity := getenv("EPACK_IDENTITY"); identity != "" {
		env = append(env, "EPACK_IDENTITY="+identity)
	}

	// Pass through secrets listed in epack.yaml.
	// Only explicitly configured secrets are passed to collectors.
	// Reserved prefixes (EPACK_, LD_, DYLD_, _) are blocked.
	env = execsafe.AppendAllowedSecrets(env, input.Secrets, getenv)
	env = execsafe.AppendExplicitEnv(env, input.ManagedEnv)

	return env
}

func (i EnvInput) getenv() func(string) string {
	if i.Getenv != nil {
		return i.Getenv
	}
	return os.Getenv
}

// WriteConfig writes collector config to a temporary JSON file.
// Returns the file path and a cleanup function.
//
// SECURITY: Uses execsafe.WriteSecureConfigFile which creates the temp directory
// with umask 0077, eliminating the race condition between MkdirTemp and Chmod.
func WriteConfig(config map[string]interface{}) (string, func(), error) {
	return execsafe.WriteSecureConfigFile(config, "epack-collector-config-*")
}

// SanitizeStderr sanitizes collector stderr for safe inclusion in error messages.
//
// SECURITY: Collector stderr is untrusted input that could contain secrets or
// log injection attacks. This function:
//   - Truncates to a reasonable length (first 500 bytes)
//   - Escapes control characters (newlines, tabs, etc.)
//   - Redacts patterns that look like secrets (via redact.Sensitive)
//   - Replaces every passed secret value first, so truncation and pattern
//     redaction cannot split one
func SanitizeStderr(stderr string, secretValues ...string) string {
	stderr = strings.TrimRight(redact.Values(stderr, secretValues...), " \t\r\n")
	if stderr == "" {
		return "(no stderr)"
	}

	// Truncate to prevent massive error messages
	if len(stderr) > maxStderrLen {
		stderr = stderr[:maxStderrLen] + "... [truncated]"
	}

	// SECURITY: Redact sensitive patterns (tokens, secrets, API keys) AFTER
	// escaping to ensure the redaction patterns can match the escaped output.
	return redact.Sensitive(escapeControl(stderr))
}

// secretValues returns the values the collector's environment carries for
// the listed secrets, the managed credentials, and the identity passthrough,
// for redaction.
func secretValues(input EnvInput) []string {
	getenv := input.getenv()
	seen := map[string]bool{}
	var values []string
	add := func(value string) {
		if value == "" || seen[value] {
			return
		}
		seen[value] = true
		values = append(values, value)
	}
	for _, name := range input.Secrets {
		add(getenv(name))
	}
	for _, value := range input.ManagedEnv {
		add(value)
	}
	add(getenv("EPACK_IDENTITY"))
	return values
}

// escapeControl escapes control characters to prevent log injection.
func escapeControl(s string) string {
	var sanitized strings.Builder
	sanitized.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			sanitized.WriteString("\\n")
		case r == '\r':
			sanitized.WriteString("\\r")
		case r == '\t':
			sanitized.WriteString("\\t")
		case r < 32 || r == 127:
			fmt.Fprintf(&sanitized, "\\x%02x", r)
		default:
			sanitized.WriteRune(r)
		}
	}
	return sanitized.String()
}
