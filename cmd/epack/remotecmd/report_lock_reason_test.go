//go:build components

package remotecmd

import (
	"slices"
	"strings"
	"testing"

	"github.com/locktivity/epack/internal/lockprovenance"
)

// The --reason help listed bootstrap, refresh and frozen_check, and left out
// check, which 'epack run --check' sends.
func TestReportLockReasonHelp_ListsEveryAcceptedReason(t *testing.T) {
	usage := newReportLockCommand().Flags().Lookup("reason").Usage
	_, list, found := strings.Cut(usage, ": ")
	if !found {
		t.Fatalf("usage %q has no list of reasons", usage)
	}
	var got []string
	for _, reason := range strings.Split(list, ",") {
		got = append(got, strings.TrimPrefix(strings.TrimSpace(reason), "or "))
	}
	want := []string{
		lockprovenance.TriggerBootstrap,
		lockprovenance.TriggerRefresh,
		lockprovenance.TriggerFrozenCheck,
		lockprovenance.TriggerCheck,
	}
	if !slices.Equal(got, want) {
		t.Errorf("--reason help lists %v, want %v", got, want)
	}
}
