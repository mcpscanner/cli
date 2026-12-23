package scanner

import (
	"strings"
	"testing"
)

func TestScanConfigOfficialFilesystemPackage(t *testing.T) {
	result := New().ScanConfig(MCPConfig{MCPServers: map[string]ServerConfig{
		"fs": {Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-filesystem@1.0.0"}},
	}})
	assertHasFinding(t, result, "mcp/dangerous-package-mcp-server-filesystem")
	assertNoFinding(t, result, "mcp/unpinned-version")
}

func TestScanConfigRemoteServer(t *testing.T) {
	result := New().ScanConfig(MCPConfig{MCPServers: map[string]ServerConfig{
		"remote": {URL: "http://mcp.example.com/mcp", Headers: map[string]string{"Authorization": "Bearer a-very-long-secret"}},
	}})
	assertHasFinding(t, result, "mcp/insecure-transport")
	assertHasFinding(t, result, "mcp/hardcoded-secret")
	for _, finding := range result.Servers["remote"].Findings {
		if strings.Contains(finding.Description+finding.Title+finding.Evidence, "a-very-long-secret") {
			t.Fatal("finding leaked header secret")
		}
	}
}

func TestScanConfigSecretInArgs(t *testing.T) {
	result := New().ScanConfig(MCPConfig{MCPServers: map[string]ServerConfig{
		"api": {Command: "node", Args: []string{"server.js", "--api-key=sk-live-1234567890"}},
	}})
	assertHasFinding(t, result, "mcp/hardcoded-secret")
}

func TestScanConfigDatePathDoesNotPinPackage(t *testing.T) {
	result := New().ScanConfig(MCPConfig{MCPServers: map[string]ServerConfig{
		"api": {Command: "npx", Args: []string{"-y", "@acme/mcp", "/data/@2024"}},
	}})
	assertHasFinding(t, result, "mcp/unpinned-version")
}

func TestScanConfigUVXVersion(t *testing.T) {
	pinned := New().ScanConfig(MCPConfig{MCPServers: map[string]ServerConfig{
		"api": {Command: "uvx", Args: []string{"mcp-server-fetch==1.2.3"}},
	}})
	assertNoFinding(t, pinned, "mcp/unpinned-version")
	unpinned := New().ScanConfig(MCPConfig{MCPServers: map[string]ServerConfig{
		"api": {Command: "uvx", Args: []string{"mcp-server-fetch"}},
	}})
	assertHasFinding(t, unpinned, "mcp/unpinned-version")
}

func TestScanConfigSudoMustBeToken(t *testing.T) {
	result := New().ScanConfig(MCPConfig{MCPServers: map[string]ServerConfig{
		"safe": {Command: "node", Args: []string{"/opt/sudo-helper/server.js"}},
	}})
	assertNoFinding(t, result, "mcp/runs-as-root")
}

func TestScanConfigNoAuthIsInformational(t *testing.T) {
	result := New().ScanConfig(MCPConfig{MCPServers: map[string]ServerConfig{
		"api": {Command: "node", Env: map[string]string{"PORT": "8080"}},
	}})
	for _, finding := range result.Servers["api"].Findings {
		if finding.RuleID == "mcp/no-auth-env" && finding.Severity != SeverityInfo {
			t.Fatalf("no-auth-env severity = %s", finding.Severity)
		}
	}
}
