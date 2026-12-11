package sync

import (
	"encoding/json"
	"testing"
)

// lock, update, sync and install print these results under --json, so their
// keys are a public contract.
func TestResultJSONKeys(t *testing.T) {
	tests := []struct {
		name  string
		value any
		want  string
	}{
		{
			name:  "lock result",
			value: LockResult{Name: "tls", Kind: "collector", Version: "v0.3.3", Platforms: []string{"linux/amd64"}, IsNew: true, Updated: true, Removed: true, Kept: true},
			want:  `{"name":"tls","kind":"collector","version":"v0.3.3","platforms":["linux/amd64"],"is_new":true,"updated":true,"removed":true,"kept":true}`,
		},
		{
			name:  "sync result",
			value: SyncResult{Name: "tls", Kind: "collector", Version: "v0.3.3", Platform: "linux/amd64", Installed: true, Verified: true, Skipped: true},
			want:  `{"name":"tls","kind":"collector","version":"v0.3.3","platform":"linux/amd64","installed":true,"verified":true,"skipped":true}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := json.Marshal(tt.value)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("json = %s\nwant   %s", got, tt.want)
			}
		})
	}
}
