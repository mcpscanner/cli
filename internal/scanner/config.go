package scanner

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/mcpscanner/cli/internal/launch"
	"github.com/mcpscanner/cli/internal/secrets"
)

type ServerConfig struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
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
	Command  string             `json:"command"`
	Package  *launch.PackageRef `json:"package,omitempty"`
	Findings []Finding          `json:"findings"`
}

func (s *Scanner) ScanConfig(config MCPConfig) *ConfigScanResult {
	servers := make(map[string]ConfigServerResult)
	var allFindings []Finding

	names := make([]string, 0, len(config.MCPServers))
	for name := range config.MCPServers {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		srv := config.MCPServers[name]
		s.progress("Analyzing config", name)

		pkg := launch.ResolvePackage(srv.Command, srv.Args)
		var findings []Finding
		findings = append(findings, analyzeCommand(name, srv.Command, srv.Args, pkg)...)
		findings = append(findings, analyzeEnvironment(name, srv.Env)...)
		findings = append(findings, analyzeArguments(name, srv.Args)...)
		findings = append(findings, analyzeRemote(name, srv.URL, srv.Headers)...)

		servers[name] = ConfigServerResult{
			Command:  srv.Command,
			Package:  pkg,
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

var dangerousPackages = []struct {
	canonical string
	aliases   []string
	risk      string
}{
	{"mcp-server-filesystem", []string{"mcp-server-filesystem", "@modelcontextprotocol/server-filesystem"}, "Full filesystem read/write access"},
	{"mcp-server-shell", []string{"mcp-server-shell"}, "Arbitrary shell command execution"},
	{"mcp-server-exec", []string{"mcp-server-exec"}, "Arbitrary code execution"},
	{"mcp-server-docker", []string{"mcp-server-docker"}, "Docker container management (potential escape)"},
}

func analyzeCommand(serverName, command string, args []string, pkg *launch.PackageRef) []Finding {
	return analyzeCommandAt(serverName, command, args, pkg, "config:"+serverName)
}

func analyzeCommandAt(serverName, command string, args []string, pkg *launch.PackageRef, target string) []Finding {
	var findings []Finding

	if isSudo(command) {
		findings = append(findings, rootFinding(serverName, target))
	} else {
		for _, arg := range args {
			if isSudo(arg) {
				findings = append(findings, rootFinding(serverName, target))
				break
			}
		}
	}

	if pkg != nil {
		for _, dangerous := range dangerousPackages {
			for _, alias := range dangerous.aliases {
				if pkg.Name == alias {
					findings = append(findings, NewFinding(
						"mcp/dangerous-package-"+dangerous.canonical,
						fmt.Sprintf("[%s] High-risk MCP package: %s", serverName, pkg.Name),
						SeverityHigh, "package",
						fmt.Sprintf("The server uses '%s' which provides: %s. This significantly increases the attack surface.", pkg.Name, dangerous.risk),
						"Review if this package is necessary. Apply least-privilege configuration. Restrict accessible paths/commands.",
						target))
				}
			}
		}
		if !pkg.Pinned {
			findings = append(findings, NewFinding(
				"mcp/unpinned-version",
				fmt.Sprintf("[%s] MCP server package is not pinned to an immutable version", serverName),
				SeverityMedium, "supply_chain",
				fmt.Sprintf("The %s package '%s' is not pinned to an exact version. A compromised update could execute malicious code.", pkg.Ecosystem, pkg.Name),
				"Pin npm and PyPI packages to an exact version. Pin container images to a SHA-256 digest.",
				target))
		}
	}

	return findings
}

func rootFinding(serverName, target string) Finding {
	return NewFinding(
		"mcp/runs-as-root",
		fmt.Sprintf("[%s] MCP server runs with sudo/root privileges", serverName),
		SeverityCritical, "privilege",
		"The MCP server command uses sudo. All tools will execute with root privileges, massively increasing blast radius.",
		"Run the MCP server as a non-root user with minimal permissions.",
		target)
}

func isSudo(value string) bool {
	value = strings.ReplaceAll(strings.TrimSpace(value), "\\", "/")
	if i := strings.LastIndex(value, "/"); i >= 0 {
		value = value[i+1:]
	}
	return strings.EqualFold(value, "sudo") || strings.EqualFold(value, "sudo.exe")
}

func analyzeEnvironment(serverName string, env map[string]string) []Finding {
	return analyzeEnvironmentAt(serverName, env, "config:"+serverName)
}

func analyzeEnvironmentAt(serverName string, env map[string]string, baseTarget string) []Finding {
	var findings []Finding
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	for _, key := range keys {
		target := fmt.Sprintf("%s#env.%s", baseTarget, key)
		if kind, ok := secrets.Detect(key, env[key]); ok {
			findings = append(findings, hardcodedSecret(serverName, kind, fmt.Sprintf("env var `%s`", key), target))
		} else if secretName(key) {
			findings = append(findings, NewFinding(
				"mcp/secret-in-env",
				fmt.Sprintf("[%s] Secret '%s' passed to MCP server", serverName, key),
				SeverityInfo, "secrets",
				fmt.Sprintf("Environment variable '%s' is intended to contain a secret. Ensure the MCP server doesn't expose it through tool outputs.", key),
				"Verify the MCP server does not log or expose environment variables. Consider using a secrets manager or an environment reference.",
				target))
		}
	}

	if len(env) > 0 && !hasAuthEnvironment(env) {
		findings = append(findings, NewFinding(
			"mcp/no-auth-env",
			fmt.Sprintf("[%s] No authentication token in server environment", serverName),
			SeverityInfo, "authentication",
			"No AUTH/TOKEN/API_KEY environment variable is set. For a stdio server this is only an informational configuration hint.",
			"If this server accepts remote connections, configure authentication and require it for all tool calls.",
			baseTarget))
	}

	return findings
}

func analyzeArguments(serverName string, args []string) []Finding {
	return analyzeArgumentsAt(serverName, args, "config:"+serverName)
}

func analyzeArgumentsAt(serverName string, args []string, baseTarget string) []Finding {
	var findings []Finding
	for i := 0; i < len(args); i++ {
		name, value := "", args[i]
		location := fmt.Sprintf("argument %d", i+1)
		if strings.HasPrefix(args[i], "-") {
			name = strings.TrimLeft(args[i], "-")
			location = "flag `" + name + "`"
			if before, after, ok := strings.Cut(args[i], "="); ok {
				name, value = strings.TrimLeft(before, "-"), after
				location = "flag `" + name + "`"
			} else if i+1 < len(args) {
				if _, ok := secrets.Detect(name, args[i+1]); ok {
					value = args[i+1]
					i++
				}
			}
		}
		if kind, ok := secrets.Detect(name, value); ok {
			target := fmt.Sprintf("%s#arg.%d", baseTarget, i+1)
			findings = append(findings, hardcodedSecret(serverName, kind, location, target))
		}
	}
	return findings
}

func analyzeRemote(serverName, rawURL string, headers map[string]string) []Finding {
	return analyzeRemoteAt(serverName, rawURL, headers, "config:"+serverName)
}

func analyzeRemoteAt(serverName, rawURL string, headers map[string]string, baseTarget string) []Finding {
	var findings []Finding
	target := baseTarget + "#url"
	if rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil && u.Scheme == "http" && !isLoopback(u.Hostname()) {
			findings = append(findings, NewFinding(
				"mcp/insecure-transport",
				fmt.Sprintf("[%s] Remote MCP server uses unencrypted HTTP", serverName),
				SeverityHigh, "transport",
				"The configured remote server uses plain HTTP. Tool calls and credentials can be intercepted or modified in transit.",
				"Use HTTPS for remote MCP servers.",
				target))
		}
		if kind, ok := secrets.Detect("", rawURL); ok {
			findings = append(findings, hardcodedSecret(serverName, kind, "server URL", target))
		}
	}

	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if kind, ok := secrets.Detect(key, headers[key]); ok {
			target := fmt.Sprintf("%s#header.%s", baseTarget, key)
			findings = append(findings, hardcodedSecret(serverName, kind, fmt.Sprintf("header `%s`", key), target))
		}
	}
	return findings
}

func hardcodedSecret(serverName, kind, location, target string) Finding {
	return NewFinding(
		"mcp/hardcoded-secret",
		fmt.Sprintf("[%s] Hardcoded %s in %s", serverName, kind, location),
		SeverityHigh, "secrets",
		fmt.Sprintf("A hardcoded %s was found in %s. The value is intentionally omitted from this report.", kind, location),
		"Replace the value with an environment or input reference and rotate the exposed credential.",
		target)
}

func isLoopback(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
}

func secretName(key string) bool {
	return strings.Contains(strings.ToUpper(key), "KEY") || strings.Contains(strings.ToUpper(key), "SECRET") || strings.Contains(strings.ToUpper(key), "TOKEN") || strings.Contains(strings.ToUpper(key), "PASSWORD") || strings.Contains(strings.ToUpper(key), "CREDENTIAL")
}

func hasAuthEnvironment(env map[string]string) bool {
	for key := range env {
		upper := strings.ToUpper(key)
		if strings.Contains(upper, "AUTH") || strings.Contains(upper, "TOKEN") || strings.Contains(upper, "API_KEY") {
			return true
		}
	}
	return false
}

func maskSecret(value string) string {
	return secrets.Mask(value)
}
