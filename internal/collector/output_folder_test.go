package collector

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// output: packs/ in epack.yaml, or -o packs/, names a folder even before it
// exists. Collect and RunAndBuild used to write a file named packs and
// replace it on every run.
func TestCollectAndRunAndBuild_TrailingSlashWritesIntoAFolder(t *testing.T) {
	dir, cfg, _ := subsetProject(t)

	for _, tc := range []struct {
		name  string
		build func(output string) (string, error)
	}{
		{name: "collect", build: func(output string) (string, error) {
			result, err := Collect(context.Background(), cfg, CollectOpts{WorkDir: dir, OutputPath: output})
			if err != nil {
				return "", err
			}
			return result.PackPath, nil
		}},
		{name: "collector run", build: func(output string) (string, error) {
			result, err := RunAndBuild(context.Background(), cfg, RunAndBuildOpts{WorkDir: dir, OutputPath: output})
			if err != nil {
				return "", err
			}
			return result.PackPath, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			folder := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+"-packs")
			packPath, err := tc.build(folder + "/")
			if err != nil {
				t.Fatalf("building into %s/: %v", folder, err)
			}

			info, err := os.Stat(folder)
			if err != nil {
				t.Fatal(err)
			}
			if !info.IsDir() {
				t.Fatalf("%s is a file, want a folder holding the pack", folder)
			}
			if filepath.Dir(packPath) != folder || !strings.HasPrefix(filepath.Base(packPath), "evidence-") || !strings.HasSuffix(packPath, ".epack") {
				t.Errorf("pack path = %q, want evidence-<timestamp>.epack inside %s", packPath, folder)
			}
			if len(packSources(t, packPath)) != 2 {
				t.Errorf("the pack at %s does not hold both collectors", packPath)
			}
		})
	}
}
