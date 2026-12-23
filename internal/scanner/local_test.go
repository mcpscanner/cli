package scanner

import (
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mcpscanner/cli/internal/clientconfig"
	"github.com/mcpscanner/cli/internal/launch"
)

func TestScanLocalScoresServersIndependently(t *testing.T) {
	env := localTestEnv(fstest.MapFS{
		"home/.cursor/mcp.json": &fstest.MapFile{Data: []byte(`{"mcpServers":{
			"safe":{"command":"node","args":["server.js"]},
			"risky":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@1.0.0","/"]},
			"disabled":{"command":"sh","args":["-c","dangerous"],"disabled":true}
		}}`)},
	})
	result := New().ScanLocal(env, nil)
	if result.OverallGrade != "C" || result.GradeCounts["A"] != 1 || result.GradeCounts["C"] != 1 || len(result.GradeCounts) != 2 {
		t.Fatalf("unexpected grades: %#v", result)
	}
	for _, server := range result.Servers {
		switch server.Name {
		case "safe":
			if server.Score != 100 || server.Grade != "A" {
				t.Errorf("safe server scored %d/%s", server.Score, server.Grade)
			}
		case "risky":
			if !hasRule(server.Findings, "mcp/broad-filesystem-scope") || !hasRule(server.Findings, "mcp/dangerous-package-mcp-server-filesystem") || hasRule(server.Findings, "mcp/unpinned-version") {
				t.Errorf("unexpected risky findings: %#v", server.Findings)
			}
		case "disabled":
			if !server.Disabled || !hasRule(server.Findings, "mcp/shell-command") {
				t.Errorf("disabled server was not fully scanned: %#v", server)
			}
		}
	}
}

func TestScanLocalNewRules(t *testing.T) {
	tests := []struct {
		name, command, arg, rule string
	}{
		{"sensitive path", "node", "~/.ssh/id_rsa", "mcp/sensitive-path"},
		{"etc path", "node", "--directory=/etc", "mcp/sensitive-path"},
		{"privileged container", "docker", "--privileged", "mcp/container-escape"},
		{"socket mount", "docker", "--volume=/var/run/docker.sock:/sock", "mcp/container-escape"},
		{"root mount", "docker", "--mount=type=bind,source=/,target=/host", "mcp/container-escape"},
		{"shell", "bash", "-c", "mcp/shell-command"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			args := []string{test.arg}
			if test.command == "docker" {
				args = []string{"run", test.arg, "example/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
			}
			server := clientconfig.Server{Name: "test", Client: "test", Scope: "user", Command: test.command, Args: args}
			pkg := launch.ResolvePackage(test.command, args)
			findings := analyzeLocalRules(server, pkg, clientconfig.Env{Home: "/home/test"}, "local:test")
			if !hasRule(findings, test.rule) {
				t.Fatalf("missing %s in %#v", test.rule, findings)
			}
		})
	}
}

func TestScanLocalCmdLauncherIsNotShellFinding(t *testing.T) {
	result := New().ScanLocal(localTestEnv(fstest.MapFS{
		"home/.cursor/mcp.json": &fstest.MapFile{Data: []byte(`{"mcpServers":{"windows":{"command":"cmd","args":["/c","npx","-y","example@1.0.0"]}}}`)},
	}), nil)
	if hasRule(result.Servers[0].Findings, "mcp/shell-command") {
		t.Fatal("normal Windows launcher was reported as a shell command")
	}
}

func TestScanLocalDeterministicAndSafeJSON(t *testing.T) {
	secret := "github_pat_TEST" + strings.Repeat("x", 30)
	env := localTestEnv(fstest.MapFS{
		"home/.cursor/mcp.json": &fstest.MapFile{Data: []byte(`{"mcpServers":{"remote":{"url":"https://user:` + secret + `@example.com/mcp?token=` + secret + `#fragment","headers":{"Authorization":"Bearer ` + secret + `"},"env":{"API_KEY":"` + secret + `"}}}`)},
	})
	first := New().ScanLocal(env, nil)
	second := New().ScanLocal(env, nil)
	first.ScannedAt, second.ScannedAt = "", ""
	a, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("non-deterministic JSON:\n%s\n%s", a, b)
	}
	if strings.Contains(string(a), secret) {
		t.Fatal("JSON contains a secret")
	}
	if strings.Contains(string(a), "token=") || strings.Contains(string(a), "fragment") || strings.Contains(string(a), "user:") {
		t.Fatalf("unsafe URL in JSON: %s", a)
	}
}

func TestScanLocalNoServers(t *testing.T) {
	result := New().ScanLocal(localTestEnv(fstest.MapFS{}), nil)
	if result.OverallGrade != "" || result.Servers == nil || result.Warnings == nil || result.GradeCounts == nil {
		t.Fatalf("unexpected empty result: %#v", result)
	}
}

func localTestEnv(files fstest.MapFS) clientconfig.Env {
	return clientconfig.Env{GOOS: "linux", Home: "/home", Getenv: func(string) string { return "" }, FS: files}
}

func hasRule(findings []Finding, rule string) bool {
	for _, finding := range findings {
		if finding.RuleID == rule {
			return true
		}
	}
	return false
}
