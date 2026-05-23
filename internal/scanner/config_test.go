package scanner

import "testing"

func TestScanConfig_RunsAsRoot(t *testing.T) {
	config := MCPConfig{MCPServers: map[string]ServerConfig{
		"shell": {Command: "sudo", Args: []string{"npx", "-y", "mcp-server-shell"}},
	}}

	s := New()
	result := s.ScanConfig(config)

	assertHasFinding(t, result, "mcp/runs-as-root")
}

func TestScanConfig_DangerousPackage(t *testing.T) {
	config := MCPConfig{MCPServers: map[string]ServerConfig{
		"fs": {Command: "npx", Args: []string{"-y", "mcp-server-filesystem", "/tmp"}},
	}}

	s := New()
	result := s.ScanConfig(config)

	assertHasFinding(t, result, "mcp/dangerous-package-mcp-server-filesystem")
}

func TestScanConfig_MultipleDangerousPackages(t *testing.T) {
	config := MCPConfig{MCPServers: map[string]ServerConfig{
		"fs":    {Command: "npx", Args: []string{"-y", "mcp-server-filesystem"}},
		"shell": {Command: "npx", Args: []string{"-y", "mcp-server-shell"}},
	}}

	s := New()
	result := s.ScanConfig(config)

	assertHasFinding(t, result, "mcp/dangerous-package-mcp-server-filesystem")
	assertHasFinding(t, result, "mcp/dangerous-package-mcp-server-shell")
}

func TestScanConfig_UnpinnedVersion(t *testing.T) {
	config := MCPConfig{MCPServers: map[string]ServerConfig{
		"api": {Command: "npx", Args: []string{"-y", "@acme/mcp-api-server"}},
	}}

	s := New()
	result := s.ScanConfig(config)

	assertHasFinding(t, result, "mcp/unpinned-version")
}

func TestScanConfig_PinnedVersion(t *testing.T) {
	config := MCPConfig{MCPServers: map[string]ServerConfig{
		"api": {Command: "npx", Args: []string{"-y", "@acme/mcp-api-server@1.2.3"}},
	}}

	s := New()
	result := s.ScanConfig(config)

	assertNoFinding(t, result, "mcp/unpinned-version")
}

func TestScanConfig_SecretInEnv(t *testing.T) {
	config := MCPConfig{MCPServers: map[string]ServerConfig{
		"api": {
			Command: "node",
			Args:    []string{"server.js"},
			Env:     map[string]string{"API_KEY": "sk-1234567890abcdef"},
		},
	}}

	s := New()
	result := s.ScanConfig(config)

	assertHasFinding(t, result, "mcp/secret-in-env")
}

func TestScanConfig_NoAuthEnv(t *testing.T) {
	config := MCPConfig{MCPServers: map[string]ServerConfig{
		"api": {
			Command: "node",
			Args:    []string{"server.js"},
			Env:     map[string]string{"PORT": "8080"},
		},
	}}

	s := New()
	result := s.ScanConfig(config)

	assertHasFinding(t, result, "mcp/no-auth-env")
}

func TestScanConfig_WithAuthEnv(t *testing.T) {
	config := MCPConfig{MCPServers: map[string]ServerConfig{
		"api": {
			Command: "node",
			Args:    []string{"server.js"},
			Env:     map[string]string{"AUTH_TOKEN": "secret123"},
		},
	}}

	s := New()
	result := s.ScanConfig(config)

	assertNoFinding(t, result, "mcp/no-auth-env")
}

func TestScanConfig_CleanServer(t *testing.T) {
	config := MCPConfig{MCPServers: map[string]ServerConfig{
		"safe": {Command: "node", Args: []string{"my-mcp-server.js"}},
	}}

	s := New()
	result := s.ScanConfig(config)

	if result.TotalFindings != 0 {
		t.Errorf("expected 0 findings for clean server, got %d", result.TotalFindings)
	}
	if result.Grade != "A" {
		t.Errorf("expected grade A, got %s", result.Grade)
	}
}

func TestScanConfig_ScoreCalculation(t *testing.T) {
	config := MCPConfig{MCPServers: map[string]ServerConfig{
		"dangerous": {
			Command: "sudo",
			Args:    []string{"npx", "-y", "mcp-server-shell"},
			Env:     map[string]string{"PORT": "8080"},
		},
	}}

	s := New()
	result := s.ScanConfig(config)

	if result.Score >= 50 {
		t.Errorf("expected score < 50 for dangerous config, got %d", result.Score)
	}
	if result.Grade != "F" {
		t.Errorf("expected grade F, got %s", result.Grade)
	}
}

func TestScanConfig_MultipleServers(t *testing.T) {
	config := MCPConfig{MCPServers: map[string]ServerConfig{
		"safe":      {Command: "node", Args: []string{"server.js"}},
		"dangerous": {Command: "npx", Args: []string{"-y", "mcp-server-exec"}},
	}}

	s := New()
	result := s.ScanConfig(config)

	if len(result.Servers) != 2 {
		t.Errorf("expected 2 servers, got %d", len(result.Servers))
	}
	if result.TotalFindings == 0 {
		t.Error("expected findings for dangerous server")
	}
}

func TestMaskSecret(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"short", "****"},
		{"12345678", "****"},
		{"sk-1234567890abcdef", "sk-1***********cdef"},
	}
	for _, tt := range tests {
		got := maskSecret(tt.input)
		if got != tt.want {
			t.Errorf("maskSecret(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func assertHasFinding(t *testing.T, result *ConfigScanResult, ruleID string) {
	t.Helper()
	for _, srv := range result.Servers {
		for _, f := range srv.Findings {
			if f.RuleID == ruleID {
				return
			}
		}
	}
	t.Errorf("expected finding %q not found", ruleID)
}

func assertNoFinding(t *testing.T, result *ConfigScanResult, ruleID string) {
	t.Helper()
	for _, srv := range result.Servers {
		for _, f := range srv.Findings {
			if f.RuleID == ruleID {
				t.Errorf("unexpected finding %q", ruleID)
				return
			}
		}
	}
}
