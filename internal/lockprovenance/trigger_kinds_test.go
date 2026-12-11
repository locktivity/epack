package lockprovenance

import (
	"slices"
	"testing"
)

// TriggerKinds is the one list of reasons Build accepts, so the CLI help
// built from it can't leave one out.
func TestTriggerKindsAreWhatBuildAccepts(t *testing.T) {
	t.Parallel()

	want := []string{TriggerBootstrap, TriggerRefresh, TriggerFrozenCheck, TriggerCheck}
	if !slices.Equal(TriggerKinds, want) {
		t.Fatalf("TriggerKinds = %v, want %v", TriggerKinds, want)
	}
	for _, kind := range TriggerKinds {
		if err := validateTrigger(kind); err != nil {
			t.Errorf("validateTrigger(%q) = %v", kind, err)
		}
	}
	if err := validateTrigger("nightly"); err == nil {
		t.Error("validateTrigger accepted a kind not in TriggerKinds")
	}
}
