package componentsdk

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// watchTestModule writes a component module that, run with a path, copies
// that file to out.txt in its working directory.
func watchTestModule(t *testing.T) (projectDir string) {
	t.Helper()
	if testing.Short() {
		t.Skip("builds a Go module")
	}
	if runtime.GOOS == "windows" {
		t.Skip("runs the built binary")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}
	projectDir = filepath.Join(t.TempDir(), "watchcomp")
	if err := os.MkdirAll(projectDir, 0o755); err != nil {
		t.Fatal(err)
	}
	main := `package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--capabilities" {
		fmt.Println(` + "`" + `{"name":"watchcomp","kind":"utility","version":"0.0.1"}` + "`" + `)
		return
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
	if err := os.WriteFile("out.txt", data, 0o600); err != nil {
		os.Exit(4)
	}
}
`
	for name, content := range map[string]string{"go.mod": "module example.com/watchcomp\n\ngo 1.21\n", "main.go": main} {
		if err := os.WriteFile(filepath.Join(projectDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return projectDir
}

// watchOnce runs Watch until the first run ends or fails, then cancels it
// and returns what happened.
func watchOnce(t *testing.T, projectDir, workDir string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan string, 16)
	done := make(chan error, 1)
	go func() {
		done <- Watch(ctx, WatchOptions{
			ProjectDir:    projectDir,
			BinaryPath:    filepath.Join(projectDir, "watchcomp"),
			Args:          args,
			WorkDir:       workDir,
			OnBuildFailed: func(err error) { events <- "build failed: " + err.Error() },
			OnStartFailed: func(err error) { events <- "start failed: " + err.Error() },
			OnRunExit:     func(code int, err error) { events <- fmt.Sprintf("exit %d, %v", code, err) },
		})
	}()

	var event string
	select {
	case event = <-events:
	case <-time.After(2 * time.Minute):
		t.Fatal("the component never ran")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Watch: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("Watch did not return after its context ended")
	}
	return event
}

// Watch mode used to fail every run with "working directory is required",
// reported as a build failure.
func TestWatch_RunsComponentInWorkDir(t *testing.T) {
	projectDir := watchTestModule(t)
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "input.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	if event := watchOnce(t, projectDir, workDir, "input.txt"); event != "exit 0, <nil>" {
		t.Fatalf("first event = %q, want exit 0", event)
	}
	if data, err := os.ReadFile(filepath.Join(workDir, "out.txt")); err != nil || string(data) != "hello" {
		t.Errorf("out.txt = %q, %v; want the component to run in %s", data, err, workDir)
	}
}

func TestWatch_ReportsAFailureToStart(t *testing.T) {
	projectDir := watchTestModule(t)
	missing := filepath.Join(t.TempDir(), "missing")

	event := watchOnce(t, projectDir, missing, "input.txt")

	if !strings.HasPrefix(event, "start failed: ") {
		t.Errorf("first event = %q, want a start failure", event)
	}
}
