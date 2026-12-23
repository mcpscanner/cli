package main

import (
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/mcpscanner/cli/internal/scanner"
)

func TestLocalCLIFailOnWritesCompleteReport(t *testing.T) {
	binary := buildTestBinary(t)
	home := t.TempDir()
	writeTestConfig(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers":{"risky":{"command":"npx","args":["-y","unpinned-package"],"env":{"API_KEY":"a7Q9x2K4m8Z1"}}}}`)
	command := exec.Command(binary, "scan", "--local", "--format", "json", "--fail-on", "high")
	command.Env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home)
	output, err := command.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("got error %v, want exit code 2; output: %s", err, output)
	}
	var result scanner.LocalScanResult
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("invalid JSON report: %v: %s", err, output)
	}
	if len(result.Servers) != 1 || result.Servers[0].Name != "risky" || result.SeverityCounts.High != 1 {
		t.Fatalf("incomplete report: %#v", result)
	}
}

func TestLocalCLIFlagValidation(t *testing.T) {
	binary := buildTestBinary(t)
	for _, args := range [][]string{
		{"scan", "--local", "https://example.com"},
		{"scan", "--local", "--token", "secret"},
		{"scan", "--local", "--format", "html"},
		{"scan", "--project", "."},
		{"scan", "--local", "--fail-on", "info"},
	} {
		command := exec.Command(binary, args...)
		output, err := command.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || strings.Contains(string(output), "Usage:") {
			t.Errorf("%v: unexpected exit/output: %v %s", args, err, output)
		}
	}
}

func TestLocalOutputsNeverContainSecrets(t *testing.T) {
	binary := buildTestBinary(t)
	home := t.TempDir()
	secrets := []string{
		"a7Q!9x2K", "b8R!3v7L", "c9S!4w8M", "d0T!5y9N",
		"e1U!6z0P", "f2V!7a1Q", "g3W!8b2R",
	}
	config := `{"mcpServers":{"remote":{
		"command":"node","args":["--password","` + secrets[1] + `","--api-key=` + secrets[2] + `"],
		"env":{"ENV_SECRET":"` + secrets[0] + `"},
		"url":"https://user:` + secrets[4] + `@example.com/mcp?access_token=` + secrets[5] + `",
		"headers":{"Authorization":"Bearer ` + secrets[3] + `"}
	}}}`
	writeTestConfig(t, filepath.Join(home, ".cursor", "mcp.json"), config)
	writeTestConfig(t, filepath.Join(home, ".gemini", "settings.json"), `{"mcpServers":{"broken":`+secrets[6]+`}}`)

	for _, args := range [][]string{
		{"scan", "--local", "--no-progress"},
		{"scan", "--local", "--no-progress", "--verbose"},
		{"scan", "--local", "--no-progress", "--format", "json"},
		{"scan", "--local", "--no-progress", "--format", "json", "--verbose"},
	} {
		command := exec.Command(binary, args...)
		command.Env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v: %s", args, err, output)
		}
		for _, secret := range secrets {
			assertNoSecretSubstring(t, args, output, secret)
		}
	}
}

func TestLocalPackagesDoNotExecuteOrUseNetwork(t *testing.T) {
	paths := []string{"internal/clientconfig", "internal/launch", "internal/secrets"}
	files := []string{}
	for _, directory := range paths {
		entries, err := os.ReadDir(directory)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".go") {
				files = append(files, filepath.Join(directory, entry.Name()))
			}
		}
	}
	files = append(files, "internal/scanner/local.go")
	for _, name := range files {
		parsed, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range parsed.Imports {
			importPath, _ := strconv.Unquote(spec.Path.Value)
			if importPath == "os/exec" || importPath == "net" || importPath == "net/http" {
				t.Errorf("%s imports %s", name, importPath)
			}
		}
	}
}

func buildTestBinary(t *testing.T) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "mcpscanner")
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if output, err := exec.Command("go", "build", "-o", name, ".").CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v: %s", err, output)
	}
	return name
}

func writeTestConfig(t *testing.T, name, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertNoSecretSubstring(t *testing.T, args []string, output []byte, secret string) {
	t.Helper()
	for start := 0; start < len(secret); start++ {
		for end := start + 4; end <= len(secret); end++ {
			if strings.Contains(string(output), secret[start:end]) {
				t.Fatalf("%v leaked secret substring %q", args, secret[start:end])
			}
		}
	}
}
