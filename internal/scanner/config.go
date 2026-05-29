package scanner

import (
	"fmt"
	"regexp"
	"strings"
)

type ServerConfig struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
}

type MCPConfig struct {
	MCPServers map[string]ServerConfig `json:"mcpServers"`
}

type ConfigScanResult struct {
	Servers        map[string]ConfigServerResult `json:"servers"`
	TotalFindings  int                           `json:"total_findings"`
	SeverityCounts SeverityCounts                `json:"severity_counts"`
	Score          int                           `json:"score"`
	Grade          string                        `json:"grade"`
}

type ConfigServerResult struct {
	Command  string    `json:"command"`
	Findings []Finding `json:"findings"`
}

func (s *Scanner) ScanConfig(config MCPConfig) *ConfigScanResult {
	servers := make(map[string]ConfigServerResult)
	var allFindings []Finding

	for name, srv := range config.MCPServers {
		s.progress("Analyzing config", name)

		var findings []Finding
		findings = append(findings, analyzeCommand(name, srv.Command, srv.Args)...)
		findings = append(findings, analyzeEnvironment(name, srv.Env)...)

		servers[name] = ConfigServerResult{
			Command:  srv.Command,
			Findings: findings,
		}
		allFindings = append(allFindings, findings...)
	}

	score, grade := CalculateScore(allFindings)

	return &ConfigScanResult{
		Servers:        servers,
		TotalFindings:  len(allFindings),
		SeverityCounts: CountBySeverity(allFindings),
		Score:          score,
		Grade:          grade,
	}
}

var reSecretKey = regexp.MustCompile(`(?i)KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL`)
var reAuthKey = regexp.MustCompile(`(?i)AUTH|TOKEN|API_KEY`)

func analyzeCommand(serverName, command string, args []string) []Finding {
	var findings []Finding
	fullCmd := command + " " + strings.Join(args, " ")
	target := fmt.Sprintf("config:%s", serverName)

	if strings.Contains(command, "sudo") || strings.Contains(strings.Join(args, " "), "sudo") {
		findings = append(findings, NewFinding(
			"mcp/runs-as-root",
			fmt.Sprintf("[%s] MCP server runs with sudo/root privileges", serverName),
			SeverityCritical, "privilege",
			"The MCP server command uses sudo. All tools will execute with root privileges, massively increasing blast radius.",
			"Run the MCP server as a non-root user with minimal permissions.",
			target))
	}

	dangerousPackages := map[string]string{
		"mcp-server-filesystem": "Full filesystem read/write access",
		"mcp-server-shell":      "Arbitrary shell command execution",
		"mcp-server-exec":       "Arbitrary code execution",
		"mcp-server-docker":     "Docker container management (potential escape)",
	}

	for pkg, risk := range dangerousPackages {
		if strings.Contains(fullCmd, pkg) {
			findings = append(findings, NewFinding(
				fmt.Sprintf("mcp/dangerous-package-%s", pkg),
				fmt.Sprintf("[%s] High-risk MCP package: %s", serverName, pkg),
				SeverityHigh, "package",
				fmt.Sprintf("The server uses '%s' which provides: %s. This significantly increases the attack surface.", pkg, risk),
				"Review if this package is necessary. Apply least-privilege configuration. Restrict accessible paths/commands.",
				target))
		}
	}

	if strings.Contains(command, "npx") && !regexp.MustCompile(`@[\d.]`).MatchString(fullCmd) {
		findings = append(findings, NewFinding(
			"mcp/unpinned-version",
			fmt.Sprintf("[%s] MCP server uses npx without pinned version", serverName),
			SeverityMedium, "supply_chain",
			"Running MCP server via npx without a pinned version. A compromised package update could execute malicious code.",
			"Pin to a specific version: npx @package@1.2.3 instead of npx @package.",
			target))
	}

	return findings
}

func analyzeEnvironment(serverName string, env map[string]string) []Finding {
	var findings []Finding
	target := fmt.Sprintf("config:%s", serverName)

	for key, value := range env {
		if reSecretKey.MatchString(key) {
			masked := maskSecret(value)
			findings = append(findings, NewFinding(
				"mcp/secret-in-env",
				fmt.Sprintf("[%s] Secret '%s' passed to MCP server", serverName, key),
				SeverityInfo, "secrets",
				fmt.Sprintf("Environment variable '%s' contains a secret value (%s). While using env vars for secrets is acceptable, ensure the MCP server doesn't expose this value through tool outputs.", key, masked),
				"Verify the MCP server does not log or expose environment variables. Consider using a secrets manager.",
				target))
		}
	}

	if len(env) > 0 {
		hasAuth := false
		for key := range env {
			if reAuthKey.MatchString(key) {
				hasAuth = true
				break
			}
		}
		if !hasAuth {
			findings = append(findings, NewFinding(
				"mcp/no-auth-env",
				fmt.Sprintf("[%s] No authentication token in server environment", serverName),
				SeverityMedium, "authentication",
				"No AUTH/TOKEN/API_KEY environment variable is set. The MCP server may not require authentication.",
				"Configure an authentication token and require it for all tool calls.",
				target))
		}
	}

	return findings
}

func maskSecret(value string) string {
	if len(value) <= 8 {
		return "****"
	}
	return value[:4] + strings.Repeat("*", len(value)-8) + value[len(value)-4:]
}
