package jsonutil

import (
	"encoding/json"
	"strings"
	"testing"
)

type keyCaseItem struct {
	Path string `json:"path"`
}

type keyCasePayload struct {
	Name  string          `json:"name"`
	Items []keyCaseItem   `json:"items"`
	Extra json.RawMessage `json:"extra,omitempty"`
}

func TestDecodeStrict_KeyNamesMatchExactly(t *testing.T) {
	refused := []struct {
		input, wantMsg string
	}{
		{`{"Name":"a"}`, `invalid JSON: json: unknown field "Name"`},
		{`{"name":"a","NAME":"b"}`, `invalid JSON: json: unknown field "NAME"`},
		{`{"items":[{"path":"a"},{"PATH":"b"}]}`, `invalid JSON: json: unknown field "PATH" at /items/1`},
		{`{"items":[{"path":"a","Path":"b"}]}`, `invalid JSON: json: unknown field "Path" at /items/0`},
	}
	for _, tt := range refused {
		t.Run(tt.input, func(t *testing.T) {
			got, err := DecodeStrict[keyCasePayload]([]byte(tt.input))
			if err == nil {
				t.Fatalf("DecodeStrict accepted it as %+v", got)
			}
			if err.Error() != tt.wantMsg {
				t.Errorf("error = %q, want %q", err.Error(), tt.wantMsg)
			}
		})
	}

	got, err := DecodeStrict[keyCasePayload]([]byte(`{"name":"a","items":[{"path":"b"}],"extra":{"Any":1,"any":2}}`))
	if err != nil {
		t.Fatalf("exact keys: %v", err)
	}
	if got.Name != "a" || len(got.Items) != 1 || got.Items[0].Path != "b" || !strings.Contains(string(got.Extra), `"Any":1`) {
		t.Errorf("decoded %+v", got)
	}
}
