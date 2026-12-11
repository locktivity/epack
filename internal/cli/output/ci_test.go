package output

import "testing"

// ciVariables are the CI systems' variables, listed apart from ciEnvVars so
// a name dropped from that list fails these tests.
var ciVariables = []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI", "CODEBUILD_BUILD_ID", "JENKINS_URL", "BUILDKITE", "TF_BUILD"}

func TestInCI_RecognizesEachCISystem(t *testing.T) {
	for _, name := range ciVariables {
		getenv := func(key string) string {
			if key == name {
				return "true"
			}
			return ""
		}
		if !InCI(getenv) {
			t.Errorf("%s set should turn on CI mode", name)
		}
	}
	if InCI(func(string) string { return "" }) {
		t.Error("no CI variable set should leave CI mode off")
	}
}
