package output

// ciEnvVars are set by CI systems; any of them turns on CI mode.
var ciEnvVars = []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI", "CODEBUILD_BUILD_ID", "JENKINS_URL", "BUILDKITE", "TF_BUILD"}

// InCI reports whether getenv describes a CI job.
func InCI(getenv func(string) string) bool {
	for _, name := range ciEnvVars {
		if getenv(name) != "" {
			return true
		}
	}
	return false
}
