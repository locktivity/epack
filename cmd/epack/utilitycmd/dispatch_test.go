//go:build components

package utilitycmd

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/locktivity/epack/errors"
	"github.com/locktivity/epack/internal/cli/exitmap"
	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/internal/digest"
	"github.com/locktivity/epack/internal/securityaudit"
	"github.com/locktivity/epack/internal/userconfig"
	"github.com/spf13/cobra"
)

func TestExitCodes_InWrapperRange(t *testing.T) {
	// Exit codes 10-19 are reserved for wrapper errors
	// Verify component exit codes are in this range
	codes := []struct {
		name string
		code int
	}{
		{"ExitComponentNotFound", componenttypes.ExitComponentNotFound},
		{"ExitVerifyFailed", componenttypes.ExitVerifyFailed},
		{"ExitPackVerifyFailed", componenttypes.ExitPackVerifyFailed},
		{"ExitLockfileMissing", componenttypes.ExitLockfileMissing},
		{"ExitRunDirFailed", componenttypes.ExitRunDirFailed},
		{"ExitConfigFailed", componenttypes.ExitConfigFailed},
		{"ExitPackRequired", componenttypes.ExitPackRequired},
		{"ExitDependencyMissing", componenttypes.ExitDependencyMissing},
	}

	for _, c := range codes {
		t.Run(c.name, func(t *testing.T) {
			if c.code < 10 || c.code > 19 {
				t.Errorf("%s = %d, want value in range 10-19", c.name, c.code)
			}
		})
	}
}

// installUtility installs script as the utility viewer v1.0.0 under a fresh
// HOME, pinned in the utilities lock by its digest.
func installUtility(t *testing.T, script []byte) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("verified binary execution fails closed on windows")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolving home: %v", err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", "")

	binaryPath, err := userconfig.UtilityInstallPath("viewer", "v1.0.0")
	if err != nil {
		t.Fatalf("install path: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(binaryPath), 0o700); err != nil {
		t.Fatalf("creating install dir: %v", err)
	}
	if err := os.WriteFile(binaryPath, script, 0o700); err != nil {
		t.Fatalf("writing utility: %v", err)
	}
	lf := userconfig.NewUtilitiesLock()
	lf.SetUtility("viewer", componenttypes.LockedUtility{
		Version: "v1.0.0",
		Platforms: map[string]componenttypes.LockedPlatform{
			runtime.GOOS + "-" + runtime.GOARCH: {Digest: digest.FromBytes(script).String()},
		},
	})
	if err := lf.Save(); err != nil {
		t.Fatalf("saving utilities lock: %v", err)
	}
}

func testCommand() *cobra.Command {
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	return cmd
}

func TestDispatchUtilityPassesExitCodeAndRemovesCopy(t *testing.T) {
	installUtility(t, []byte("#!/bin/sh\nexit 3\n"))
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	err := dispatchUtility(testCommand(), "viewer", nil, false)

	msg, code := exitmap.ToExit(err)
	if code != 3 || msg != "" {
		t.Errorf("ToExit() = (%q, %d), want (\"\", 3)", msg, code)
	}
	left, _ := filepath.Glob(filepath.Join(tmp, "epack-exec-*"))
	if len(left) != 0 {
		t.Errorf("temp copies left after the utility exited: %v", left)
	}
}

func TestDispatchUtility_StrictProductionRefusesUnpinned(t *testing.T) {
	installUtility(t, []byte("#!/bin/sh\ntouch \"$1\"\n"))
	t.Setenv("EPACK_STRICT_PRODUCTION", "1")
	sink := &installAuditSink{}
	securityaudit.SetSink(sink)
	t.Cleanup(func() { securityaudit.SetSink(nil) })
	ran := filepath.Join(t.TempDir(), "ran")

	err := dispatchUtility(testCommand(), "viewer", []string{ran}, true)

	if err == nil || !strings.Contains(err.Error(), "strict production mode forbids insecure execution overrides for utility_cli") {
		t.Fatalf("err = %v, want strict production to refuse the override", err)
	}
	if _, statErr := os.Stat(ran); statErr == nil {
		t.Fatal("the utility ran unverified in strict production mode")
	}
	if !hasAuditEvent(sink, "utility_cli") {
		t.Errorf("no insecure-bypass audit event for utility_cli: %+v", sink.Snapshot())
	}
}

func TestDispatchUtility_RecordsTheUnpinnedOverride(t *testing.T) {
	installUtility(t, []byte("#!/bin/sh\ntouch \"$1\"\n"))
	t.Setenv("EPACK_STRICT_PRODUCTION", "")
	sink := &installAuditSink{}
	securityaudit.SetSink(sink)
	t.Cleanup(func() { securityaudit.SetSink(nil) })
	ran := filepath.Join(t.TempDir(), "ran")

	if err := dispatchUtility(testCommand(), "viewer", []string{ran}, true); err != nil {
		t.Fatalf("dispatchUtility: %v", err)
	}
	if _, err := os.Stat(ran); err != nil {
		t.Fatalf("the utility did not run outside strict production: %v", err)
	}
	if !hasAuditEvent(sink, "utility") {
		t.Errorf("no insecure-bypass audit event for utility: %+v", sink.Snapshot())
	}
}

func hasAuditEvent(sink *installAuditSink, component string) bool {
	for _, evt := range sink.Snapshot() {
		if evt.Type == securityaudit.EventInsecureBypass && evt.Component == component {
			return true
		}
	}
	return false
}

// Wrapper failures used to exit 1: utilitycmd's own error type carried the
// code, but nothing read it.
func TestDispatchUtility_WrapperFailuresKeepTheirExitCode(t *testing.T) {
	tests := []struct {
		name     string
		utility  string
		setup    func(t *testing.T)
		wantExit int
		wantCode errors.Code
	}{
		{
			name:     "not installed",
			utility:  "exporter",
			setup:    func(t *testing.T) { installUtility(t, []byte("#!/bin/sh\nexit 0\n")) },
			wantExit: componenttypes.ExitComponentNotFound,
			wantCode: errors.ComponentNotFound,
		},
		{
			name:    "binary missing",
			utility: "viewer",
			setup: func(t *testing.T) {
				installUtility(t, []byte("#!/bin/sh\nexit 0\n"))
				if err := os.Remove(utilityBinaryPath(t)); err != nil {
					t.Fatal(err)
				}
			},
			wantExit: componenttypes.ExitComponentNotFound,
			wantCode: errors.BinaryNotFound,
		},
		{
			name:    "binary changed after install",
			utility: "viewer",
			setup: func(t *testing.T) {
				installUtility(t, []byte("#!/bin/sh\nexit 0\n"))
				f, err := os.OpenFile(utilityBinaryPath(t), os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = f.WriteString("x")
				_ = f.Close()
			},
			wantExit: componenttypes.ExitVerifyFailed,
			wantCode: errors.DigestMismatch,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.setup(t)

			err := dispatchUtility(testCommand(), tt.utility, nil, false)

			if _, code := exitmap.ToExit(err); code != tt.wantExit {
				t.Errorf("exit code = %d, want %d: %v", code, tt.wantExit, err)
			}
			if code := errors.CodeOf(err); code != tt.wantCode {
				t.Errorf("error code = %q, want %q", code, tt.wantCode)
			}
		})
	}
}

func utilityBinaryPath(t *testing.T) string {
	t.Helper()
	path, err := userconfig.UtilityInstallPath("viewer", "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	return path
}
