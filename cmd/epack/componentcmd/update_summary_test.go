//go:build components

package componentcmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// epack update used to say "unchanged" for a collector it had just added to
// the lockfile, and "Lockfile updated" when nothing moved.
func TestUpdate_SaysAddedForANewEntryAndUpdatedOnlyWhenSomethingMoved(t *testing.T) {
	dir, registry := tlsProject(t, "")
	mustExecute(t, newLockCommand())

	const emailDNSSource = "locktivity/epack-collector-email-dns"
	registry.newest[emailDNSSource] = "v0.3.3"
	cfg := "stream: acme/prod\ncollectors:\n  tls:\n    source: " + tlsSource + "@^0.3\n  email-dns:\n    source: " + emailDNSSource + "@^0.3\n"
	if err := os.WriteFile(filepath.Join(dir, "epack.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	stdout := mustExecute(t, newUpdateCommand())
	if !strings.Contains(stdout, "added email-dns@v0.3.3") {
		t.Errorf("update should say added email-dns@v0.3.3:\n%s", stdout)
	}
	if strings.Contains(stdout, "unchanged email-dns") {
		t.Errorf("update called the new entry unchanged:\n%s", stdout)
	}
	if !strings.Contains(stdout, "Lockfile updated") {
		t.Errorf("update added an entry but didn't say the lockfile was updated:\n%s", stdout)
	}

	stdout = mustExecute(t, newUpdateCommand())
	if strings.Contains(stdout, "Lockfile updated") {
		t.Errorf("update moved nothing but said the lockfile was updated:\n%s", stdout)
	}
	if !strings.Contains(stdout, "locked tls@v0.3.3") || !strings.Contains(stdout, "locked email-dns@v0.3.3") {
		t.Errorf("update should list each entry as lock does:\n%s", stdout)
	}

	registry.newest[tlsSource] = "v0.3.4"
	stdout = mustExecute(t, newUpdateCommand(), "tls")
	if !strings.Contains(stdout, "updated tls@v0.3.4") || !strings.Contains(stdout, "Lockfile updated") {
		t.Errorf("update should say tls moved to v0.3.4 and the lockfile was updated:\n%s", stdout)
	}
}
