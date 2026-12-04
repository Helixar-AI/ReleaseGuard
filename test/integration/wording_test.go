package integration_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublicText_NoForbiddenPhrases(t *testing.T) {
	paths := []string{
		"README.md",
		"action.yml",
		"skills/releaseguard/SKILL.md",
		"cmd/releaseguard/main.go",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			text := readRepositoryFile(t, path)
			if phrase := forbiddenPublicPhrase(text); phrase != "" {
				t.Errorf("%s contains %q", path, phrase)
			}
		})
	}

	for index, phrase := range forbiddenPublicPhrases() {
		t.Run(fmt.Sprintf("detects mixed-case phrase %d", index+1), func(t *testing.T) {
			input := mixedCase(phrase)
			if forbiddenPublicPhrase(input) == "" {
				t.Fatalf("detector did not recognize mixed-case form of %q", phrase)
			}
		})
	}
}

func TestPublicText_READMEStatesScope(t *testing.T) {
	readme := readRepositoryFile(t, "README.md")
	want := []string{
		"Not checked: the contents of archives; TLS and other protocol configuration; JSON Web Tokens; cryptography compiled into binaries other than Go build information; algorithms negotiated at run time; source code; files over the configured size limit and files in excluded paths.",
		"This inventory does not prove that a listed algorithm is used, that an unlisted algorithm is absent, or that any key or certificate is valid or trusted. A library entry states what the library version implements, not what the release calls.",
	}
	for _, sentence := range want {
		if !strings.Contains(readme, sentence) {
			t.Errorf("README is missing required scope statement %q", sentence)
		}
	}
}

func TestAction_CBOMInputDeclared(t *testing.T) {
	action := readRepositoryFile(t, "action.yml")
	inputs, ok := textBetween(action, "inputs:\n", "\noutputs:\n")
	if !ok {
		t.Fatal("action inputs block not found")
	}
	cbomInput, ok := textBetween(inputs, "  cbom:\n", "\n  fix:\n")
	if !ok {
		t.Fatal("cbom input not found")
	}
	if !strings.Contains(cbomInput, `default: "false"`) {
		t.Error("cbom input default is not false")
	}

	checkStep, ok := textBetween(action, "- name: Run releaseguard check\n", "- name: Generate SBOM\n")
	if !ok {
		t.Fatal("check step not found")
	}
	for _, fragment := range []string{
		"CBOM_ENABLED: ${{ inputs.cbom }}",
		`[ "$CBOM_ENABLED" = "true" ]`,
		"CBOM_ARGS+=(--cbom)",
		`"${CBOM_ARGS[@]}"`,
	} {
		if !strings.Contains(checkStep, fragment) {
			t.Errorf("check step is missing %q", fragment)
		}
	}
}

func readRepositoryFile(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(path)))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func forbiddenPublicPhrase(text string) string {
	text = strings.ToLower(text)
	for _, phrase := range forbiddenPublicPhrases() {
		phrase = strings.ToLower(phrase)
		if strings.Contains(text, phrase) {
			return phrase
		}
	}
	return ""
}

func forbiddenPublicPhrases() []string {
	return []string{
		strings.Join([]string{"quantum", "-", "proof"}, ""),
		strings.Join([]string{"quantum", " ", "proof"}, ""),
		strings.Join([]string{"quantum", "-", "safe", " ", "guarantee"}, ""),
		strings.Join([]string{"post", "-", "AI", " ", "encryption"}, ""),
		strings.Join([]string{"immut", "able"}, ""),
		strings.Join([]string{"fail", "-", "open"}, ""),
		strings.Join([]string{"fail", " ", "open"}, ""),
	}
}

func mixedCase(text string) string {
	var result strings.Builder
	for index, r := range text {
		if index%2 == 0 {
			result.WriteString(strings.ToUpper(string(r)))
		} else {
			result.WriteString(strings.ToLower(string(r)))
		}
	}
	return result.String()
}

func textBetween(text, start, end string) (string, bool) {
	startIndex := strings.Index(text, start)
	if startIndex < 0 {
		return "", false
	}
	startIndex += len(start)
	endIndex := strings.Index(text[startIndex:], end)
	if endIndex < 0 {
		return "", false
	}
	return text[startIndex : startIndex+endIndex], true
}
