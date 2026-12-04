package cdxtest

import "testing"

func TestValidate_RejectsDocumentWithoutBomFormat(t *testing.T) {
	if err := Validate(t, []byte(`{"specVersion":"1.6"}`)); err == nil {
		t.Fatal("Validate() error = nil, want a schema validation error")
	}
}
