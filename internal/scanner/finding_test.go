package scanner

import "testing"

func TestFindingFingerprintDistinguishesTools(t *testing.T) {
	first := NewFinding("mcp/code-execution", "Tool 'first' can execute code", SeverityCritical, "code_execution", "first", "Sandbox it.", "https://mcp.example.com")
	second := NewFinding("mcp/code-execution", "Tool 'second' can execute code", SeverityCritical, "code_execution", "second", "Sandbox it.", "https://mcp.example.com")
	repeated := NewFinding("mcp/code-execution", "Tool 'first' can execute code", SeverityCritical, "code_execution", "first", "Sandbox it.", "https://mcp.example.com")

	if first.Fingerprint == second.Fingerprint {
		t.Error("findings for different tools must have different fingerprints")
	}
	if first.Fingerprint != repeated.Fingerprint {
		t.Error("identical findings must have stable fingerprints")
	}
}
