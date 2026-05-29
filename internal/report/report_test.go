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

func testConfigResult() *scanner.ConfigScanResult {
	return &scanner.ConfigScanResult{
		Servers: map[string]scanner.ConfigServerResult{
			"shell": {
				Command: "sudo",
				Findings: []scanner.Finding{
					{RuleID: "mcp/runs-as-root", Title: "[shell] runs as root", Severity: scanner.SeverityCritical, Category: "privilege", Description: "uses sudo", Remediation: "drop privileges", Target: "config:shell"},
				},
			},
			"safe": {Command: "node", Findings: nil},
		},
		TotalFindings:  1,
		SeverityCounts: scanner.SeverityCounts{Critical: 1},
		Score:          60,
		Grade:          "D",
	}
}

func TestGetConfig(t *testing.T) {
	if _, ok := GetConfig("json").(*JSONReporter); !ok {
		t.Error("GetConfig('json') should return JSONReporter")
	}
	if _, ok := GetConfig("text").(*TextReporter); !ok {
		t.Error("GetConfig('text') should return TextReporter")
	}
	if _, ok := GetConfig("unknown").(*TextReporter); !ok {
		t.Error("GetConfig default should be TextReporter")
	}
}

func TestJSONReporter_Config(t *testing.T) {
	var buf bytes.Buffer
	if err := (&JSONReporter{}).ReportConfig(testConfigResult(), &buf); err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("config JSON invalid: %v", err)
	}
	if parsed["grade"] != "D" {
		t.Errorf("grade = %v, want D", parsed["grade"])
	}
}

func TestTextReporter_Config(t *testing.T) {
	var buf bytes.Buffer
	if err := (&TextReporter{}).ReportConfig(testConfigResult(), &buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"Config Security Scan Report", "Grade: D", "shell", "runs as root", "No findings.", "codelake"} {
		if !strings.Contains(out, want) {
			t.Errorf("config text output missing %q", want)
		}
	}
}

func TestTextReporter_AllSeverities(t *testing.T) {
	r := testResult()
	r.Findings = []scanner.Finding{
		{RuleID: "a", Title: "c", Severity: scanner.SeverityCritical, Category: "x", Description: "d", Remediation: "r", Target: "t"},
		{RuleID: "b", Title: "h", Severity: scanner.SeverityHigh, Category: "x", Description: "d", Remediation: "r", Target: "t"},
		{RuleID: "c", Title: "m", Severity: scanner.SeverityMedium, Category: "x", Description: "d", Remediation: "r", Target: "t"},
		{RuleID: "d", Title: "l", Severity: scanner.SeverityLow, Category: "x", Description: "d", Remediation: "r", Target: "t"},
	}
	var buf bytes.Buffer
	if err := (&TextReporter{}).Report(r, &buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, tag := range []string{"[CRITICAL]", "[HIGH]", "[MEDIUM]", "[LOW]"} {
		if !strings.Contains(out, tag) {
			t.Errorf("text output missing severity tag %q", tag)
		}
	}
}

func TestHTMLReporter_FailedScan(t *testing.T) {
	r := testResult()
	r.Score = nil
	r.Grade = "N/A"
	r.ScanStatus = "failed"
	var buf bytes.Buffer
	if err := (&HTMLReporter{}).Report(r, &buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "grade-NA") {
		t.Error("HTML output should use grade-NA class for N/A grade")
	}
	if !strings.Contains(out, "<!DOCTYPE html>") {
		t.Error("HTML output missing doctype")
	}
}
