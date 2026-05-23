package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mcpscanner/cli/internal/scanner"
)

func testResult() *scanner.ScanResult {
	score := 45
	return &scanner.ScanResult{
		ServerURL:  "https://mcp.example.com/api",
		Transport:  "http",
		ScanStatus: "complete",
		ToolsFound: 2,
		Tools: []scanner.ToolInfo{
			{Name: "read_file", Description: "reads files", Parameters: 1, RiskLevel: "medium"},
			{Name: "exec_cmd", Description: "runs commands", Parameters: 1, RiskLevel: "critical"},
		},
		Findings: []scanner.Finding{
			{
				Tool: "mcp_scanner", RuleID: "mcp/code-execution", Title: "Tool 'exec_cmd' can execute code",
				Severity: scanner.SeverityCritical, Category: "code_execution",
				Description: "The tool allows code execution.", Remediation: "Sandbox it.",
				Target: "https://mcp.example.com/api",
			},
			{
				Tool: "mcp_scanner", RuleID: "mcp/no-tls", Title: "Uses HTTP",
				Severity: scanner.SeverityHigh, Category: "transport",
				Description: "No TLS.", Remediation: "Use HTTPS.",
				Target: "https://mcp.example.com/api",
			},
			{
				Tool: "mcp_scanner", RuleID: "mcp/scan-cors-check-skipped", Title: "CORS skipped",
				Severity: scanner.SeverityInfo, Category: "operational",
				Description: "OPTIONS failed.", Remediation: "Check manually.",
				Target: "https://mcp.example.com/api",
			},
		},
		TotalFindings:  3,
		SeverityCounts: scanner.SeverityCounts{Critical: 1, High: 1, Info: 1},
		Score:          &score,
		Grade:          "F",
		ScanDurationMs: 1234,
		ScannedAt:      "2026-05-23T12:00:00Z",
	}
}

func TestJSONReporter(t *testing.T) {
	var buf bytes.Buffer
	r := &JSONReporter{}
	if err := r.Report(testResult(), &buf); err != nil {
		t.Fatal(err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}

	if parsed["server_url"] != "https://mcp.example.com/api" {
		t.Errorf("server_url = %v", parsed["server_url"])
	}
	if parsed["grade"] != "F" {
		t.Errorf("grade = %v", parsed["grade"])
	}
}

func TestTextReporter(t *testing.T) {
	var buf bytes.Buffer
	r := &TextReporter{}
	if err := r.Report(testResult(), &buf); err != nil {
		t.Fatal(err)
	}

	out := buf.String()

	checks := []string{
		"MCP Scanner",
		"mcp.example.com",
		"45/100",
		"Grade: F",
		"CRITICAL",
		"exec_cmd",
		"Operational Notes",
		"mcpscanner",
		"codelake",
	}
	for _, c := range checks {
		if !strings.Contains(out, c) {
			t.Errorf("text output missing %q", c)
		}
	}
}

func TestHTMLReporter(t *testing.T) {
	var buf bytes.Buffer
	r := &HTMLReporter{}
	if err := r.Report(testResult(), &buf); err != nil {
		t.Fatal(err)
	}

	out := buf.String()

	checks := []string{
		"<!DOCTYPE html>",
		"mcp.example.com",
		"grade-F",
		"mcp/code-execution",
		"CRITICAL",
		"Operational Notes",
		"mcpscanner",
		"codelake",
	}
	for _, c := range checks {
		if !strings.Contains(out, c) {
			t.Errorf("HTML output missing %q", c)
		}
	}
}

func TestTextReporter_NilScore(t *testing.T) {
	result := testResult()
	result.Score = nil
	result.Grade = "N/A"

	var buf bytes.Buffer
	r := &TextReporter{}
	if err := r.Report(result, &buf); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(buf.String(), "Score: N/A") {
		t.Error("expected 'Score: N/A' for nil score")
	}
}

func TestGet(t *testing.T) {
	if _, ok := Get("json").(*JSONReporter); !ok {
		t.Error("Get('json') should return JSONReporter")
	}
	if _, ok := Get("html").(*HTMLReporter); !ok {
		t.Error("Get('html') should return HTMLReporter")
	}
	if _, ok := Get("text").(*TextReporter); !ok {
		t.Error("Get('text') should return TextReporter")
	}
	if _, ok := Get("unknown").(*TextReporter); !ok {
		t.Error("Get('unknown') should default to TextReporter")
	}
}
