package collectortest

import (
	"testing"
)

func TestShortRunsTheScenariosAndARaceSample(t *testing.T) {
	s := demoSuite(demo{})
	report, err := check(s, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range report.Violations {
		t.Errorf("%s/%s: %s", v.Check, v.Case, v.Message)
	}
	// Three HTTP operations, each run under 500 and 429-once.
	if want := len(s.Scenarios) + 3*2; report.Runs != want {
		t.Errorf("runs = %d, want %d", report.Runs, want)
	}
}

func TestShortJudgesNoFaultRun(t *testing.T) {
	report, err := check(demoSuite(demo{zeroOnError: true, failRun: true}), true)
	if err != nil {
		t.Fatal(err)
	}
	if v := violationsOf(report, "faults"); len(v) > 0 {
		t.Errorf("short reported fault violations, which only the full suite judges: %+v", v)
	}
	expectViolation(t, checkDemo(t, demo{zeroOnError: true}), "faults", "value changed from 72 to 0")
}

func TestShortStillRunsEachRunsChecks(t *testing.T) {
	report, err := check(demoSuite(demo{leakToken: true}), true)
	if err != nil {
		t.Fatal(err)
	}
	expectViolation(t, report, "secrets", "DEMO_TOKEN")
}
