package cdxtest

import (
	"embed"
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const bomSchemaURL = "http://cyclonedx.org/schema/bom-1.6.schema.json"

//go:embed schema/bom-1.6.schema.json schema/spdx.schema.json schema/jsf-0.82.schema.json
var schemas embed.FS

var (
	schemaOnce     sync.Once
	compiledSchema *jsonschema.Schema
	schemaError    error
)

type schemaID struct {
	ID string `json:"$id"`
}

type offlineSchemaLoader struct{}

func (offlineSchemaLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("schema resource %q is not embedded", url)
}

// Validate checks a CycloneDX document against the embedded 1.6 schema and
// fails t when the document is invalid.
func Validate(t testing.TB, doc []byte) {
	t.Helper()
	if err := validate(doc); err != nil {
		t.Fatalf("CycloneDX document validation failed: %v", err)
	}
}

func validate(doc []byte) error {
	schema, err := loadSchema()
	if err != nil {
		return err
	}
	var value any
	if err := json.Unmarshal(doc, &value); err != nil {
		return fmt.Errorf("decode document: %w", err)
	}
	return schema.Validate(value)
}

func loadSchema() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		compiledSchema, schemaError = compileSchema()
	})
	return compiledSchema, schemaError
}

func compileSchema() (*jsonschema.Schema, error) {
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	compiler.UseLoader(offlineSchemaLoader{})

	for _, name := range []string{
		"schema/bom-1.6.schema.json",
		"schema/spdx.schema.json",
		"schema/jsf-0.82.schema.json",
	} {
		data, err := schemas.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read embedded schema %q: %w", name, err)
		}
		var id schemaID
		if err := json.Unmarshal(data, &id); err != nil {
			return nil, fmt.Errorf("decode embedded schema %q: %w", name, err)
		}
		if id.ID == "" {
			return nil, fmt.Errorf("embedded schema %q has no $id", name)
		}
		var schema any
		if err := json.Unmarshal(data, &schema); err != nil {
			return nil, fmt.Errorf("decode embedded schema %q: %w", name, err)
		}
		if err := compiler.AddResource(id.ID, schema); err != nil {
			return nil, fmt.Errorf("register embedded schema %q: %w", id.ID, err)
		}
	}

	compiled, err := compiler.Compile(bomSchemaURL)
	if err != nil {
		return nil, fmt.Errorf("compile CycloneDX schema: %w", err)
	}
	return compiled, nil
}
