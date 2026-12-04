package cdxtest

import (
	"errors"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestValidate_RejectsDocumentWithoutBomFormat(t *testing.T) {
	err := validate([]byte(`{"specVersion":"1.6"}`))
	var validationError *jsonschema.ValidationError
	if !errors.As(err, &validationError) {
		t.Fatalf("validate() error = %v, want *jsonschema.ValidationError", err)
	}
	if !strings.Contains(validationError.Error(), "bomFormat") {
		t.Fatalf("validation error = %v, want message naming bomFormat", validationError)
	}
}
