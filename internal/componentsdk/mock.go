package componentsdk

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/locktivity/epack/internal/componenttypes"
	"github.com/locktivity/epack/pack"
	"github.com/locktivity/epack/pack/builder"
)

// MockOptions configures mock generation.
type MockOptions struct {
	// OutputDir is where to write the generated files.
	OutputDir string

	// Kind is the component kind to generate mocks for.
	Kind componenttypes.ComponentKind
}

// MockResult contains the result of mock generation.
type MockResult struct {
	// FilesCreated is the list of files created.
	FilesCreated []string
}

// GenerateMocks creates sample input files for testing components.
func GenerateMocks(opts MockOptions) (*MockResult, error) {
	// Create output directory if needed
	if err := os.MkdirAll(opts.OutputDir, 0755); err != nil {
		return nil, fmt.Errorf("creating output directory: %w", err)
	}

	var files []string
	var err error

	switch opts.Kind {
	case componenttypes.KindTool:
		files, err = generateToolMocks(opts.OutputDir)
	case componenttypes.KindCollector:
		files, err = generateCollectorMocks(opts.OutputDir)
	case componenttypes.KindRemote:
		files, err = generateRemoteMocks(opts.OutputDir)
	case componenttypes.KindUtility:
		files, err = generateUtilityMocks(opts.OutputDir)
	default:
		return nil, fmt.Errorf("unsupported component type: %s", opts.Kind)
	}

	if err != nil {
		return nil, err
	}

	return &MockResult{FilesCreated: files}, nil
}

// generateToolMocks creates mock inputs for testing tools: a sample pack and
// a script that runs a tool on it the way epack tool does.
func generateToolMocks(outputDir string) ([]string, error) {
	packPath, digest, err := writeSamplePack(outputDir)
	if err != nil {
		return nil, err
	}

	scriptPath := filepath.Join(outputDir, "test-tool.sh")
	scriptContent := strings.Replace(`#!/bin/sh
# Runs a tool on sample-evidence.epack the way epack tool does. The pack is
# named by EPACK_PACK_PATH, and the tool writes result.json and outputs/ to
# a new run folder named by EPACK_RUN_DIR. Prints what the tool wrote.
#
# Usage: ./test-tool.sh ./epack-tool-<name> [args...]
set -eu

TOOL="${1:?Usage: $0 <tool-binary> [args...]}"
shift
DIR="$(cd "$(dirname "$0")" && pwd)"
NAME="$(basename "$TOOL")"
TMP="${TMPDIR:-/tmp}"
RUN_DIR="$(mktemp -d "${TMP%/}/epack-tool-run.XXXXXX")"

echo "Testing tool: $TOOL"
echo "Input pack: $DIR/sample-evidence.epack"
echo "Run folder: $RUN_DIR"
echo ""

status=0
EPACK_RUN_ID="$(date -u +%Y-%m-%dT%H-%M-%S)-000000Z-000000" \
EPACK_RUN_DIR="$RUN_DIR" \
EPACK_TOOL_NAME="${NAME#epack-tool-}" \
EPACK_PROTOCOL_VERSION=1 \
EPACK_PACK_PATH="$DIR/sample-evidence.epack" \
EPACK_PACK_DIGEST=@PACK_DIGEST@ \
  "$TOOL" "$@" || status=$?

echo ""
if [ -f "$RUN_DIR/result.json" ]; then
  echo "=== result.json ==="
  cat "$RUN_DIR/result.json"
  echo ""
else
  echo "The tool wrote no result.json"
fi
for f in "$RUN_DIR"/outputs/*; do
  [ -f "$f" ] || continue
  echo "=== outputs/$(basename "$f") ==="
  cat "$f"
  echo ""
done
exit "$status"
`, "@PACK_DIGEST@", digest, 1)
	if err := os.WriteFile(scriptPath, []byte(scriptContent), 0755); err != nil {
		return nil, fmt.Errorf("writing test script: %w", err)
	}

	return []string{packPath, scriptPath}, nil
}

// writeSamplePack builds sample-evidence.epack, a small pack for tools and
// utilities to read, and returns its path and digest.
func writeSamplePack(outputDir string) (string, string, error) {
	packPath := filepath.Join(outputDir, "sample-evidence.epack")
	b := builder.New("example/sample-evidence")
	b.AddSource("sample-collector", "v1.0.0")
	sample := `{
  "timestamp": "2024-01-01T00:00:00Z",
  "collector": "sample-collector",
  "data": {
    "example_field": "example_value",
    "secret_field": "AKIAIOSFODNN7EXAMPLE"
  }
}
`
	if err := b.AddArtifact("sample-collector.json", []byte(sample)); err != nil {
		return "", "", fmt.Errorf("adding sample evidence: %w", err)
	}
	if err := b.Build(packPath); err != nil {
		return "", "", fmt.Errorf("building sample pack: %w", err)
	}
	p, err := pack.Open(packPath)
	if err != nil {
		return "", "", fmt.Errorf("reading sample pack: %w", err)
	}
	defer func() { _ = p.Close() }()
	return packPath, p.Manifest().PackDigest, nil
}

// generateCollectorMocks creates mock inputs for testing collectors: a JSON
// config and a script that runs a collector the way epack does, with the
// config named by EPACK_COLLECTOR_CONFIG and nothing on stdin.
func generateCollectorMocks(outputDir string) ([]string, error) {
	configPath := filepath.Join(outputDir, "config.json")
	configContent := `{
  "level": "trust",
  "targets": ["example"]
}
`
	if err := os.WriteFile(configPath, []byte(configContent), 0644); err != nil {
		return nil, fmt.Errorf("writing config: %w", err)
	}

	scriptPath := filepath.Join(outputDir, "run-collector.sh")
	scriptContent := `#!/bin/sh
# Runs a collector the way epack does. Config arrives as the JSON file named
# by EPACK_COLLECTOR_CONFIG, never on stdin. Export the variables your
# collector lists under secrets: in epack.yaml before running.
#
# Usage: ./run-collector.sh ./epack-collector-<name>
set -eu

COLLECTOR="${1:?Usage: $0 <collector-binary>}"
DIR="$(cd "$(dirname "$0")" && pwd)"
NAME="$(basename "$COLLECTOR")"
mkdir -p "$DIR/output"

EPACK_COLLECTOR_NAME="${NAME#epack-collector-}" \
EPACK_PROTOCOL_VERSION=1 \
EPACK_COLLECTOR_CONFIG="$DIR/config.json" \
EPACK_COLLECTOR_OUTPUT_DIR="$DIR/output" \
  "$COLLECTOR" < /dev/null
`
	if err := os.WriteFile(scriptPath, []byte(scriptContent), 0755); err != nil {
		return nil, fmt.Errorf("writing run script: %w", err)
	}

	return []string{configPath, scriptPath}, nil
}

// generateRemoteMocks creates mock inputs for testing remote adapters.
func generateRemoteMocks(outputDir string) ([]string, error) {
	var files []string

	// Create sample push request
	pushPath := filepath.Join(outputDir, "sample-push-request.json")
	pushContent := `{
  "action": "push",
  "pack_path": "./sample-evidence.epack",
  "destination": "registry.example.com/org/sample-evidence:v1.0.0",
  "options": {
    "force": false,
    "sign": true
  }
}
`
	if err := os.WriteFile(pushPath, []byte(pushContent), 0644); err != nil {
		return nil, fmt.Errorf("writing push request: %w", err)
	}
	files = append(files, pushPath)

	// Create sample pull request
	pullPath := filepath.Join(outputDir, "sample-pull-request.json")
	pullContent := `{
  "action": "pull",
  "source": "registry.example.com/org/sample-evidence:v1.0.0",
  "output_path": "./downloaded.epack",
  "options": {
    "verify": true
  }
}
`
	if err := os.WriteFile(pullPath, []byte(pullContent), 0644); err != nil {
		return nil, fmt.Errorf("writing pull request: %w", err)
	}
	files = append(files, pullPath)

	// Create sample list request
	listPath := filepath.Join(outputDir, "sample-list-request.json")
	listContent := `{
  "action": "list",
  "registry": "registry.example.com",
  "prefix": "org/",
  "options": {
    "include_tags": true,
    "limit": 50
  }
}
`
	if err := os.WriteFile(listPath, []byte(listContent), 0644); err != nil {
		return nil, fmt.Errorf("writing list request: %w", err)
	}
	files = append(files, listPath)

	// Create test script
	scriptPath := filepath.Join(outputDir, "test-remote.sh")
	scriptContent := `#!/bin/bash
# Test script for running your remote adapter with sample inputs
#
# Usage: ./test-remote.sh ./your-remote-binary

REMOTE="${1:?Usage: $0 <remote-binary>}"
SCRIPT_DIR="$(dirname "$0")"

echo "Testing remote adapter: $REMOTE"
echo ""

# Test capabilities
echo "=== Capabilities ==="
"$REMOTE" --capabilities
echo ""

# Test list operation (customize based on your adapter)
echo "=== List Request ==="
cat "$SCRIPT_DIR/sample-list-request.json" | "$REMOTE"
echo ""
`
	if err := os.WriteFile(scriptPath, []byte(scriptContent), 0755); err != nil {
		return nil, fmt.Errorf("writing test script: %w", err)
	}
	files = append(files, scriptPath)

	return files, nil
}

// generateUtilityMocks creates mock inputs for testing utilities.
func generateUtilityMocks(outputDir string) ([]string, error) {
	var files []string

	packPath, _, err := writeSamplePack(outputDir)
	if err != nil {
		return nil, err
	}
	files = append(files, packPath)

	// Create test script for utility
	scriptPath := filepath.Join(outputDir, "test-utility.sh")
	scriptContent := `#!/bin/bash
# Test script for running your utility with sample inputs
#
# Usage: ./test-utility.sh ./your-utility-binary

UTILITY="${1:?Usage: $0 <utility-binary>}"
SCRIPT_DIR="$(dirname "$0")"

echo "Testing utility: $UTILITY"
echo ""

# Test capabilities
echo "=== Capabilities ==="
"$UTILITY" --capabilities
echo ""

# Test with sample evidence pack
echo "=== Running with sample pack ==="
"$UTILITY" "$SCRIPT_DIR/sample-evidence.epack"
`
	if err := os.WriteFile(scriptPath, []byte(scriptContent), 0755); err != nil {
		return nil, fmt.Errorf("writing test script: %w", err)
	}
	files = append(files, scriptPath)

	return files, nil
}
