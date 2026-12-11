package push

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/locktivity/epack/pack/builder"
)

func TestPush_MalformedPackIsMarked(t *testing.T) {
	t.Chdir(t.TempDir())
	notZip := filepath.Join(t.TempDir(), "bad.epack")
	if err := os.WriteFile(notZip, []byte("not a zip"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	_, err := Push(context.Background(), Options{Remote: "locktivity", PackPath: notZip})
	if !errors.Is(err, ErrMalformedPack) {
		t.Errorf("Push(not a zip) = %v, want ErrMalformedPack", err)
	}

	good := filepath.Join(t.TempDir(), "evidence.epack")
	b := builder.New("acme/prod")
	if err := b.AddBytes("artifacts/okta.json", []byte(`{"users": 12}`)); err != nil {
		t.Fatalf("AddBytes: %v", err)
	}
	if err := b.Build(good); err != nil {
		t.Fatalf("Build: %v", err)
	}
	_, err = Push(context.Background(), Options{Remote: "locktivity", PackPath: good})
	if err == nil || errors.Is(err, ErrMalformedPack) {
		t.Errorf("Push(good pack, no epack.yaml) = %v, want an error that is not ErrMalformedPack", err)
	}
}
