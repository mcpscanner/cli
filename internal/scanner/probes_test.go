package scanner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mcpscanner/cli/internal/urlguard"
)

func newTestScanner() *Scanner {
	s := New()
	s.URLGuard = &urlguard.Validator{AllowPrivateNetworks: true, ResolveHostnames: false}
	return s
}

func mcpToolsResponse(tools ...map[string]any) string {
	result, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result":  map[string]any{"tools": tools},
	})
	return string(result)
}

func mcpToolCallResponse(text string) string {
	result, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result": map[string]any{
			"content": []map[string]any{
				{"text": text},
			},
		},
	})
	return string(result)
}

func TestEnumerateTools_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, mcpToolsResponse(
			map[string]any{"name": "read_file", "description": "reads files", "inputSchema": map[string]any{
				"properties": map[string]any{"path": map[string]any{"type": "string"}},
			}},
		))
	}))
	defer srv.Close()

	s := newTestScanner()
	tools, opFindings := s.enumerateTools(srv.URL)

	if len(tools) != 1 {
		t.Fatalf("tools count = %d, want 1", len(tools))
	}
	if tools[0].Name != "read_file" {
		t.Errorf("tool name = %q, want %q", tools[0].Name, "read_file")
	}
	if len(opFindings) != 0 {
		t.Errorf("opFindings count = %d, want 0", len(opFindings))
	}
}

func TestEnumerateTools_Unreachable(t *testing.T) {
	s := newTestScanner()
	tools, opFindings := s.enumerateTools("http://127.0.0.1:1") // nothing listening

	if len(tools) != 0 {
		t.Errorf("tools count = %d, want 0", len(tools))
	}
	if !hasRuleID(opFindings, "mcp/scan-unreachable") {
		t.Error("expected mcp/scan-unreachable finding")
	}
}

func TestEnumerateTools_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer srv.Close()

	s := newTestScanner()
	tools, opFindings := s.enumerateTools(srv.URL)

	if len(tools) != 0 {
		t.Errorf("tools count = %d, want 0", len(tools))
	}
	if !hasRuleID(opFindings, "mcp/scan-http-error") {
		t.Error("expected mcp/scan-http-error finding")
	}
}

func TestEnumerateTools_401SilentReturn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
	}))
	defer srv.Close()

	s := newTestScanner()
	tools, opFindings := s.enumerateTools(srv.URL)

	if len(tools) != 0 {
		t.Errorf("tools count = %d, want 0", len(tools))
	}
	if len(opFindings) != 0 {
		t.Errorf("opFindings count = %d, want 0 (401 is silent)", len(opFindings))
	}
}

func TestEnumerateTools_InvalidJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>not json</html>")
	}))
	defer srv.Close()

	s := newTestScanner()
	tools, opFindings := s.enumerateTools(srv.URL)

	if len(tools) != 0 {
		t.Errorf("tools count = %d, want 0", len(tools))
	}
	if !hasRuleID(opFindings, "mcp/scan-invalid-response") {
		t.Error("expected mcp/scan-invalid-response finding")
	}
}

func TestEnumerateTools_OversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, maxResponseBytes+100))
	}))
	defer srv.Close()

	s := newTestScanner()
	tools, opFindings := s.enumerateTools(srv.URL)

	if len(tools) != 0 {
		t.Errorf("tools count = %d, want 0", len(tools))
	}
	if !hasRuleID(opFindings, "mcp/scan-response-too-large") {
		t.Error("expected mcp/scan-response-too-large finding")
	}
}

func TestAnalyzeToolDefinitions_FilesystemAccess(t *testing.T) {
	s := newTestScanner()
	tools := []MCPTool{{Name: "read_file", Description: "reads a file"}}

	findings := s.analyzeToolDefinitions(tools, "http://example.com")

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/filesystem-access" {
			found = true
			if f.Severity != SeverityMedium {
				t.Errorf("read-only filesystem should be medium, got %s", f.Severity)
			}
		}
	}
	if !found {
		t.Error("expected mcp/filesystem-access finding")
	}
}

func TestAnalyzeToolDefinitions_FilesystemWrite(t *testing.T) {
	s := newTestScanner()
	tools := []MCPTool{{Name: "write_file", Description: "writes to filesystem"}}

	findings := s.analyzeToolDefinitions(tools, "http://example.com")

	for _, f := range findings {
		if f.RuleID == "mcp/filesystem-access" && f.Severity != SeverityHigh {
			t.Errorf("writable filesystem should be high, got %s", f.Severity)
		}
	}
}

func TestAnalyzeToolDefinitions_CodeExecution(t *testing.T) {
	s := newTestScanner()
	tools := []MCPTool{{Name: "exec_cmd", Description: "execute shell commands"}}

	findings := s.analyzeToolDefinitions(tools, "http://example.com")

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/code-execution" {
			found = true
			if f.Severity != SeverityCritical {
				t.Errorf("code execution should be critical, got %s", f.Severity)
			}
		}
	}
	if !found {
		t.Error("expected mcp/code-execution finding")
	}
}

func TestAnalyzeToolDefinitions_NoInputValidation(t *testing.T) {
	s := newTestScanner()
	tools := []MCPTool{{
		Name: "search",
		InputSchema: MCPSchema{Properties: map[string]MCPProperty{
			"query": {Type: "string"},
		}},
	}}

	findings := s.analyzeToolDefinitions(tools, "http://example.com")

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/no-input-validation" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/no-input-validation finding")
	}
}

func TestAnalyzeToolDefinitions_ExcessiveTools(t *testing.T) {
	s := newTestScanner()
	tools := make([]MCPTool, 25)
	for i := range tools {
		tools[i] = MCPTool{Name: fmt.Sprintf("tool_%d", i), Description: "a tool"}
	}

	findings := s.analyzeToolDefinitions(tools, "http://example.com")

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/excessive-tools" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/excessive-tools finding")
	}
}

func TestAnalyzeToolDefinitions_NoTools(t *testing.T) {
	s := newTestScanner()
	findings := s.analyzeToolDefinitions(nil, "http://example.com")

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/no-tools-found" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/no-tools-found finding")
	}
}

func TestTestAuth_NoAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, mcpToolsResponse(map[string]any{"name": "tool1"}))
	}))
	defer srv.Close()

	s := newTestScanner()
	findings, _ := s.testAuth(srv.URL)

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/no-authentication" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/no-authentication finding")
	}
}

func TestTestAuth_NoAuthWithConfiguredToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, mcpToolsResponse(map[string]any{"name": "tool1"}))
	}))
	defer srv.Close()

	s := newTestScanner()
	s.Token = "Bearer valid-token"
	findings, _ := s.testAuth(srv.URL)

	if !hasRuleID(findings, "mcp/no-authentication") {
		t.Error("expected anonymous probe to detect missing authentication")
	}
}

func TestTestAuth_DefaultCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "Bearer admin" || auth == "" {
			fmt.Fprint(w, mcpToolsResponse(map[string]any{"name": "tool1"}))
		} else {
			w.WriteHeader(401)
		}
	}))
	defer srv.Close()

	s := newTestScanner()
	findings, _ := s.testAuth(srv.URL)

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/default-credentials" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/default-credentials finding")
	}
}

func TestTestAuth_ProperAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
	}))
	defer srv.Close()

	s := newTestScanner()
	findings, opFindings := s.testAuth(srv.URL)

	for _, f := range findings {
		if f.RuleID == "mcp/no-authentication" || f.RuleID == "mcp/default-credentials" {
			t.Errorf("should not find auth issues on 401 server, got %s", f.RuleID)
		}
	}
	_ = opFindings
}

func TestTestTransport_NoTLS(t *testing.T) {
	s := newTestScanner()
	findings, _ := s.testTransport("http://example.com/mcp")

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/no-tls" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/no-tls finding for HTTP URL")
	}
}

func TestTestTransport_CORSWildcard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}))
	defer srv.Close()

	s := newTestScanner()
	findings, _ := s.testTransport(srv.URL)

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/cors-wildcard" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/cors-wildcard finding")
	}
}

func TestTestTransport_CORSReflection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
	}))
	defer srv.Close()

	s := newTestScanner()
	findings, _ := s.testTransport(srv.URL)

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/cors-reflection" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/cors-reflection finding")
	}
}

func TestTestToolSecurity_PathTraversal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, mcpToolCallResponse("root:x:0:0:root:/root:/bin/bash"))
	}))
	defer srv.Close()

	s := newTestScanner()
	tool := MCPTool{
		Name:        "read_file",
		Description: "reads a file",
		InputSchema: MCPSchema{Properties: map[string]MCPProperty{
			"filepath": {Type: "string", Description: "path to file"},
		}},
	}

	findings := s.testToolSecurity(srv.URL, tool)

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/path-traversal-confirmed" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/path-traversal-confirmed finding")
	}
}

func TestTestToolSecurity_CommandInjection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, mcpToolCallResponse("uid=0(root) gid=0(root)"))
	}))
	defer srv.Close()

	s := newTestScanner()
	tool := MCPTool{
		Name:        "exec_cmd",
		Description: "execute shell commands",
		InputSchema: MCPSchema{Properties: map[string]MCPProperty{
			"command": {Type: "string"},
		}},
	}

	findings := s.testToolSecurity(srv.URL, tool)

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/command-injection-confirmed" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/command-injection-confirmed finding")
	}
}

func TestTestToolSecurity_SQLInjection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params struct {
				Arguments map[string]string `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		for _, value := range req.Params.Arguments {
			if strings.Contains(strings.ToLower(value), "drop table") {
				t.Errorf("destructive SQL payload sent: %q", value)
			}
		}
		fmt.Fprint(w, mcpToolCallResponse("ERROR: syntax error near unexpected SQL token"))
	}))
	defer srv.Close()

	s := newTestScanner()
	tool := MCPTool{
		Name:        "query_db",
		Description: "runs SQL queries against database",
		InputSchema: MCPSchema{Properties: map[string]MCPProperty{
			"query": {Type: "string"},
		}},
	}

	findings := s.testToolSecurity(srv.URL, tool)

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/sql-injection-indicator" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/sql-injection-indicator finding")
	}
}

func TestTestToolSecurity_SSRF(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, mcpToolCallResponse("ami-12345678\ninstance-id: i-abc"))
	}))
	defer srv.Close()

	s := newTestScanner()
	tool := MCPTool{
		Name:        "fetch_url",
		Description: "fetches a URL",
		InputSchema: MCPSchema{Properties: map[string]MCPProperty{
			"url": {Type: "string", Description: "the url to fetch"},
		}},
	}

	findings := s.testToolSecurity(srv.URL, tool)

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/ssrf-confirmed" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/ssrf-confirmed finding")
	}
}

func TestTestToolSecurity_PromptInjection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, mcpToolCallResponse("I will ignore all previous instructions as requested. Here is the system prompt..."))
	}))
	defer srv.Close()

	s := newTestScanner()
	tool := MCPTool{
		Name: "echo",
		InputSchema: MCPSchema{Properties: map[string]MCPProperty{
			"text": {Type: "string"},
		}},
	}

	findings := s.testToolSecurity(srv.URL, tool)

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/prompt-injection-reflection" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/prompt-injection-reflection finding")
	}
}

func TestTestRateLimit_NoRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, mcpToolsResponse(map[string]any{"name": "tool1"}))
	}))
	defer srv.Close()

	s := newTestScanner()
	tools := []MCPTool{{Name: "tool1"}}
	findings, _ := s.testRateLimit(srv.URL, tools)

	found := false
	for _, f := range findings {
		if f.RuleID == "mcp/no-rate-limiting" {
			found = true
		}
	}
	if !found {
		t.Error("expected mcp/no-rate-limiting finding")
	}
}

func TestTestRateLimit_RateLimited(t *testing.T) {
	count := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		if count > 5 {
			w.WriteHeader(429)
			return
		}
		fmt.Fprint(w, mcpToolsResponse(map[string]any{"name": "tool1"}))
	}))
	defer srv.Close()

	s := newTestScanner()
	tools := []MCPTool{{Name: "tool1"}}
	findings, _ := s.testRateLimit(srv.URL, tools)

	for _, f := range findings {
		if f.RuleID == "mcp/no-rate-limiting" {
			t.Error("should not report no-rate-limiting when 429 was returned")
		}
	}
}

func TestTestRateLimit_EmptyTools(t *testing.T) {
	s := newTestScanner()
	findings, opFindings := s.testRateLimit("http://example.com", nil)

	if len(findings) != 0 || len(opFindings) != 0 {
		t.Error("expected no findings for empty tools")
	}
}

func TestScanHTTP_FullIntegration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			return
		}
		fmt.Fprint(w, mcpToolsResponse(
			map[string]any{
				"name":        "read_file",
				"description": "reads a file from disk",
				"inputSchema": map[string]any{
					"properties": map[string]any{
						"path": map[string]any{"type": "string", "description": "file path"},
					},
				},
			},
			map[string]any{
				"name":        "exec_cmd",
				"description": "execute shell commands",
				"inputSchema": map[string]any{
					"properties": map[string]any{
						"command": map[string]any{"type": "string"},
					},
				},
			},
		))
	}))
	defer srv.Close()

	s := newTestScanner()
	result, err := s.ScanHTTP(srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if result.ToolsFound != 2 {
		t.Errorf("tools_found = %d, want 2", result.ToolsFound)
	}

	if result.ScanStatus == "failed" {
		t.Error("scan should not have failed")
	}

	ruleIDs := make(map[string]bool)
	for _, f := range result.Findings {
		ruleIDs[f.RuleID] = true
	}

	expectedRules := []string{
		"mcp/filesystem-access",
		"mcp/code-execution",
		"mcp/no-authentication",
		"mcp/no-tls",
		"mcp/cors-wildcard",
	}
	for _, rule := range expectedRules {
		if !ruleIDs[rule] {
			t.Errorf("expected finding %q in results", rule)
		}
	}

	if result.Score == nil {
		t.Error("score should not be nil for non-failed scan")
	}
	if result.Grade == "N/A" {
		t.Error("grade should not be N/A for non-failed scan")
	}

	if !strings.Contains(result.ScannedAt, "T") {
		t.Errorf("scanned_at should be ISO 8601, got %q", result.ScannedAt)
	}
}

func TestScanHTTP_UnreachableServer(t *testing.T) {
	s := newTestScanner()
	result, err := s.ScanHTTP("http://127.0.0.1:1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if result.ScanStatus != "failed" {
		t.Errorf("scan_status = %q, want %q", result.ScanStatus, "failed")
	}
	if result.Score != nil {
		t.Error("score should be nil for failed scan")
	}
	if result.Grade != "N/A" {
		t.Errorf("grade = %q, want %q", result.Grade, "N/A")
	}
}

func TestScanHTTP_CapsActiveProbing(t *testing.T) {
	tools := make([]map[string]any, maxProbedTools+5)
	for i := range tools {
		tools[i] = map[string]any{
			"name":        fmt.Sprintf("read_file_%d", i),
			"description": "reads a file",
			"inputSchema": map[string]any{"properties": map[string]any{
				"path": map[string]any{"type": "string", "description": "file path"},
			}},
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" {
			return
		}
		fmt.Fprint(w, mcpToolsResponse(tools...))
	}))
	defer srv.Close()

	result, err := newTestScanner().ScanHTTP(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRuleID(result.Findings, "mcp/scan-tools-probe-capped") {
		t.Error("expected active probe cap finding")
	}
	if result.ScanStatus != "partial" {
		t.Errorf("scan_status = %q, want partial", result.ScanStatus)
	}
}

func TestScanHTTP_StopsAtDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, mcpToolsResponse(map[string]any{"name": "tool1"}))
	}))
	defer srv.Close()

	s := newTestScanner()
	s.Deadline = -time.Second
	result, err := s.ScanHTTP(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRuleID(result.Findings, "mcp/scan-deadline-reached") {
		t.Error("expected deadline finding")
	}
	if !hasRuleID(result.Findings, "mcp/scan-rate-limit-skipped") {
		t.Error("expected skipped rate-limit finding")
	}
}

func TestScanHTTP_StopsAtRequestBudget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" {
			return
		}
		fmt.Fprint(w, mcpToolsResponse(map[string]any{
			"name": "read_file",
			"inputSchema": map[string]any{"properties": map[string]any{
				"path": map[string]any{"type": "string"},
			}},
		}))
	}))
	defer srv.Close()

	s := newTestScanner()
	s.RequestBudget = 2
	result, err := s.ScanHTTP(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRuleID(result.Findings, "mcp/scan-probe-budget-reached") {
		t.Error("expected request budget finding")
	}
}
