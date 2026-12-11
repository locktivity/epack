//go:build components

package secretcmd

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/locktivity/epack/internal/cli/output"
	"github.com/spf13/cobra"
)

func objectKeys(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatalf("not an object: %s", raw)
	}
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func firstItem(t *testing.T, raw json.RawMessage) json.RawMessage {
	t.Helper()
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil || len(items) == 0 {
		t.Fatalf("not a non-empty array: %s", raw)
	}
	return items[0]
}

// secret list --json printed Go field names, and --all printed the scope's
// Revision, which is always 0 there.
func TestList_JSONKeysAreSnakeCase(t *testing.T) {
	h := setup(t)
	readAllStdin = func() ([]byte, error) { return []byte("azure-secret"), nil }
	if err := h.run(t, "set", "AZURE_CLIENT_SECRET", "--stdin"); err != nil {
		t.Fatalf("set: %v\n%s", err, h.out)
	}
	newOutput = func(*cobra.Command) *output.Writer {
		return output.New(h.out, h.out, output.Options{NoColor: true, JSON: true})
	}

	if err := h.run(t, "list"); err != nil {
		t.Fatalf("list: %v\n%s", err, h.out)
	}
	var list map[string]json.RawMessage
	if err := json.Unmarshal(h.out.Bytes(), &list); err != nil {
		t.Fatalf("list --json: %v\n%s", err, h.out)
	}
	secret := firstItem(t, list["secrets"])
	if got, want := objectKeys(t, secret), []string{"approved_revision", "name", "needs_approval", "readers", "stored_at"}; !slices.Equal(got, want) {
		t.Errorf("secret keys = %v, want %v\n%s", got, want, secret)
	}

	if err := h.run(t, "list", "--all"); err != nil {
		t.Fatalf("list --all: %v\n%s", err, h.out)
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(h.out.Bytes(), &all); err != nil {
		t.Fatalf("list --all --json: %v\n%s", err, h.out)
	}
	scope := firstItem(t, all["scopes"])
	if got, want := objectKeys(t, scope), []string{"names", "scope"}; !slices.Equal(got, want) {
		t.Errorf("scope entry keys = %v, want %v\n%s", got, want, scope)
	}
	var entry map[string]json.RawMessage
	_ = json.Unmarshal(scope, &entry)
	if got, want := objectKeys(t, entry["scope"]), []string{"configuration", "label", "remote"}; !slices.Equal(got, want) {
		t.Errorf("scope keys = %v, want %v\n%s", got, want, scope)
	}
}

func TestList_JSONWithNothingStoredHasEmptyArrays(t *testing.T) {
	h := setup(t)
	newOutput = func(*cobra.Command) *output.Writer {
		return output.New(h.out, h.out, output.Options{NoColor: true, JSON: true})
	}
	for _, args := range [][]string{{"list"}, {"list", "--all"}} {
		if err := h.run(t, args...); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, h.out)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(h.out.Bytes(), &doc); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, h.out)
		}
		key := "secrets"
		if len(args) == 2 {
			key = "scopes"
		}
		if string(doc[key]) != "[]" {
			t.Errorf("%v %s = %s, want []", args, key, doc[key])
		}
	}
}
