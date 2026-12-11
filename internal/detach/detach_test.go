package detach

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/locktivity/epack/internal/jobs"
	"github.com/locktivity/epack/internal/procexec"
	"github.com/spf13/pflag"
)

// These names make the test binary stand in for epack: the parent spawns a
// detached child and exits at once, and the child prints where it runs and
// exits the way epack does.
const (
	helperParent       = "detach-test-parent"
	helperChild        = "detach-test-child"
	helperNestingChild = "detach-test-nesting-child"
	childDone          = "child done"
	afterNested        = "after nested: "
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case helperParent:
			os.Exit(runHelperParent(os.Args[2:]))
		case helperChild:
			os.Exit(runHelperChild(os.Args[2:]))
		case helperNestingChild:
			os.Exit(runHelperNestingChild())
		}
	}
	os.Exit(m.Run())
}

// runHelperParent spawns the child named by its first argument, or the
// plain child, with the rest as the child's arguments.
func runHelperParent(args []string) int {
	command := helperChild
	if len(args) > 0 && args[0] == helperNestingChild {
		command, args = args[0], args[1:]
	}
	result, err := Spawn(Options{Command: command, Args: args})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println(result.JobID)
	return 0
}

// runHelperChild takes an optional exit code and error message, and ends the
// way cmd/epack/main.go does.
func runHelperChild(args []string) int {
	jobs.ClaimDetachedJob()
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	wd, _ := os.Getwd()
	fmt.Printf("cwd=%s\n", wd)
	code, msg := 0, ""
	if len(args) == 2 {
		code, _ = strconv.Atoi(args[0])
		msg = args[1]
	}
	fmt.Println(childDone)
	if err := jobs.RecordExit(code, msg); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	return code
}

// runHelperNestingChild starts an epack of its own that fails, as a hook, a
// tool, or a remote adapter may, prints the status of each job once that one
// has exited, and then succeeds.
func runHelperNestingChild() int {
	jobs.ClaimDetachedJob()
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = procexec.Run(context.Background(), procexec.Spec{
		Path:   exe,
		Args:   []string{helperChild, "--", "5", "nested failed"},
		Env:    os.Environ(),
		Stdout: io.Discard,
		Stderr: os.Stderr,
	})
	wd, _ := os.Getwd()
	list, err := jobs.NewManager(filepath.Join(wd, ".epack", "jobs")).List("")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	for _, job := range list {
		fmt.Printf("%s%s\n", afterNested, job.Status)
	}
	if err := jobs.RecordExit(0, ""); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	return 0
}

func projectDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "epack.yaml"), []byte("stream: acme/prod\n"), 0o600); err != nil {
		t.Fatalf("write epack.yaml: %v", err)
	}
	return dir
}

func waitForLog(t *testing.T, path string) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		data, _ := os.ReadFile(path)
		if strings.Contains(string(data), childDone+"\n") {
			return string(data)
		}
		if time.Now().After(deadline) {
			t.Fatalf("child never finished; log:\n%s", data)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func waitForFinishedJob(t *testing.T, mgr *jobs.Manager, id string) *jobs.Job {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		job, err := mgr.Load(id)
		if err == nil && job.Status != jobs.StatusRunning {
			return job
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s never finished: %+v, %v", id, job, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The child used to run in the project root with the caller's relative
// arguments, so it read and wrote files other than the ones named.
func TestSpawn_RunsChildInCallersDirectory(t *testing.T) {
	root := projectDir(t)
	sub := filepath.Join(root, "packs")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Chdir(sub)

	result, err := Spawn(Options{Command: helperChild})
	if err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	if got, want := filepath.Dir(result.LogPath), filepath.Join(root, ".epack", "jobs"); got != want {
		t.Errorf("job log in %s, want %s so epack jobs finds it", got, want)
	}
	if log := waitForLog(t, result.LogPath); !strings.Contains(log, "cwd="+sub+"\n") {
		t.Errorf("child did not run in %s:\n%s", sub, log)
	}
}

// The job record used to be finished by a goroutine in the parent, which
// exits as soon as it has started the child, so no job ever finished.
func TestSpawn_JobFinishesAfterParentExits(t *testing.T) {
	tests := []struct {
		name      string
		childArgs []string
		status    jobs.Status
		exitCode  int
		errMsg    string
	}{
		{name: "success", status: jobs.StatusCompleted},
		{name: "failure", childArgs: []string{"3", "push failed: boom"}, status: jobs.StatusFailed, exitCode: 3, errMsg: "push failed: boom"},
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := projectDir(t)
			var stdout, stderr bytes.Buffer
			err := procexec.Run(context.Background(), procexec.Spec{
				Path:   exe,
				Args:   append([]string{helperParent}, tt.childArgs...),
				Dir:    dir,
				Stdout: &stdout,
				Stderr: &stderr,
			})
			if err != nil {
				t.Fatalf("parent: %v\n%s", err, stderr.String())
			}

			mgr := jobs.NewManager(filepath.Join(dir, ".epack", "jobs"))
			job := waitForFinishedJob(t, mgr, strings.TrimSpace(stdout.String()))
			if job.Status != tt.status {
				t.Errorf("status = %s, want %s", job.Status, tt.status)
			}
			if job.ExitCode == nil || *job.ExitCode != tt.exitCode {
				t.Errorf("exit code = %v, want %d", job.ExitCode, tt.exitCode)
			}
			if job.Error != tt.errMsg {
				t.Errorf("error = %q, want %q", job.Error, tt.errMsg)
			}
			if job.CompletedAt == nil {
				t.Error("completed_at is not set")
			}
			if job.PID <= 0 {
				t.Errorf("pid = %d, want the child's", job.PID)
			}
		})
	}
}

// The child used to pass its job variables on, so an epack it started
// recorded its own exit as the job's result while the job was still running.
func TestSpawn_NestedEpackLeavesTheJobAlone(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dir := projectDir(t)
	var stdout, stderr bytes.Buffer
	err = procexec.Run(context.Background(), procexec.Spec{
		Path:   exe,
		Args:   []string{helperParent, helperNestingChild},
		Dir:    dir,
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatalf("parent: %v\n%s", err, stderr.String())
	}

	mgr := jobs.NewManager(filepath.Join(dir, ".epack", "jobs"))
	job := waitForFinishedJob(t, mgr, strings.TrimSpace(stdout.String()))
	if job.Status != jobs.StatusCompleted || job.ExitCode == nil || *job.ExitCode != 0 || job.Error != "" {
		t.Errorf("job = %s exit %v error %q, want the child's own success", job.Status, job.ExitCode, job.Error)
	}
	log, _ := os.ReadFile(job.LogPath)
	if want := afterNested + string(jobs.StatusRunning) + "\n"; !strings.Contains(string(log), want) {
		t.Errorf("the nested epack changed the job while the child ran; log:\n%s", log)
	}
}

func TestForwardFlags(t *testing.T) {
	flags := pflag.NewFlagSet("push", pflag.ContinueOnError)
	flags.String("env", "", "")
	flags.String("notes", "", "")
	flags.String("workspace", "", "")
	flags.StringSlice("label", nil, "")
	flags.Bool("insecure-allow-unpinned", false, "")
	flags.BoolP("verbose", "v", false, "")
	flags.BoolP("yes", "y", false, "")
	flags.BoolP("detach", "d", false, "")
	flags.Bool("verify", true, "")

	err := flags.Parse([]string{
		"--env", "prod", "--notes=-d", "-vyd",
		"--label", "monthly", "--label", `has,comma`, "--label", `"quoted,label"`,
		"--insecure-allow-unpinned", "--verify=false",
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	got := ForwardFlags(flags)
	want := []string{
		"--env=prod",
		"--insecure-allow-unpinned=true",
		`--label=monthly,has,comma,"quoted,label"`,
		"--notes=-d",
		"--verbose=true",
		"--verify=false",
		"--yes=true",
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("ForwardFlags() = %q, want %q", got, want)
	}

	child := pflag.NewFlagSet("push", pflag.ContinueOnError)
	labels := child.StringSlice("label", nil, "")
	child.String("env", "", "")
	child.String("notes", "", "")
	child.Bool("insecure-allow-unpinned", false, "")
	child.Bool("verbose", false, "")
	child.Bool("verify", true, "")
	child.Bool("yes", false, "")
	if err := child.Parse(got); err != nil {
		t.Fatalf("child Parse(%q): %v", got, err)
	}
	if want := []string{"monthly", "has", "comma", "quoted,label"}; strings.Join(*labels, "|") != strings.Join(want, "|") {
		t.Errorf("child labels = %q, want %q", *labels, want)
	}
}
