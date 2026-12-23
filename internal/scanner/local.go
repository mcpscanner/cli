package scanner

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/mcpscanner/cli/internal/clientconfig"
	"github.com/mcpscanner/cli/internal/launch"
	"github.com/mcpscanner/cli/internal/secrets"
)

type LocalScanResult struct {
	SchemaVersion  int                    `json:"schema_version"`
	ScanType       string                 `json:"scan_type"`
	ScannedAt      string                 `json:"scanned_at"`
	OverallGrade   string                 `json:"overall_grade,omitempty"`
	GradeCounts    map[string]int         `json:"grade_counts"`
	SeverityCounts SeverityCounts         `json:"severity_counts"`
	Servers        []LocalServerResult    `json:"servers"`
	Warnings       []clientconfig.Warning `json:"warnings"`
}

type LocalServerResult struct {
	Name      string             `json:"name"`
	Client    string             `json:"client"`
	Scope     string             `json:"scope"`
	Source    string             `json:"source"`
	Project   string             `json:"project,omitempty"`
	Transport string             `json:"transport"`
	Disabled  bool               `json:"disabled"`
	Command   string             `json:"command,omitempty"`
	URL       string             `json:"url,omitempty"`
	Package   *launch.PackageRef `json:"package,omitempty"`
	EnvNames  []string           `json:"env_names"`
	Score     int                `json:"score"`
	Grade     string             `json:"grade"`
	Findings  []Finding          `json:"findings"`
}

func (s *Scanner) ScanLocal(env clientconfig.Env, projects []string) *LocalScanResult {
	if env.GOOS == "" {
		env.GOOS = runtime.GOOS
	}
	if env.Home == "" {
		env.Home = userHome()
	}
	discovered := clientconfig.Discover(env, projects)
	result := &LocalScanResult{
		SchemaVersion: 1,
		ScanType:      "local",
		ScannedAt:     time.Now().UTC().Format(time.RFC3339),
		GradeCounts:   map[string]int{},
		Servers:       []LocalServerResult{},
		Warnings:      discovered.Warnings,
	}
	if result.Warnings == nil {
		result.Warnings = []clientconfig.Warning{}
	}
	var allFindings []Finding
	for _, server := range discovered.Servers {
		s.progress("Analyzing local config", server.Name)
		target := localTarget(server)
		pkg := launch.ResolvePackage(server.Command, server.Args)
		findings := analyzeCommandAt(server.Name, server.Command, server.Args, pkg, target)
		findings = append(findings, analyzeEnvironmentAt(server.Name, server.Env, target)...)
		findings = append(findings, analyzeArgumentsAt(server.Name, server.Args, target)...)
		findings = append(findings, analyzeRemoteAt(server.Name, server.URL, server.Headers, target)...)
		findings = append(findings, analyzeLocalRules(server, pkg, env, target)...)
		if findings == nil {
			findings = []Finding{}
		}
		score, grade := CalculateScore(findings)
		envNames := make([]string, 0, len(server.Env))
		for name := range server.Env {
			envNames = append(envNames, name)
		}
		sort.Strings(envNames)
		result.Servers = append(result.Servers, LocalServerResult{
			Name: server.Name, Client: server.Client, Scope: server.Scope,
			Source: server.Source, Project: server.Project, Transport: server.Transport,
			Disabled: server.Disabled, Command: server.Command, URL: safeRemoteURL(server.URL),
			Package: pkg, EnvNames: envNames, Score: score, Grade: grade, Findings: findings,
		})
		allFindings = append(allFindings, findings...)
		if !server.Disabled {
			result.GradeCounts[grade]++
			if worseGrade(grade, result.OverallGrade) {
				result.OverallGrade = grade
			}
		}
	}
	result.SeverityCounts = CountBySeverity(allFindings)
	sort.Slice(result.Servers, func(i, j int) bool {
		a, b := result.Servers[i], result.Servers[j]
		if a.Client != b.Client {
			return a.Client < b.Client
		}
		if gradeRank(a.Grade) != gradeRank(b.Grade) {
			return gradeRank(a.Grade) > gradeRank(b.Grade)
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Source+a.Project < b.Source+b.Project
	})
	return result
}

func userHome() string {
	home, _ := os.UserHomeDir()
	return home
}

func localTarget(server clientconfig.Server) string {
	target := fmt.Sprintf("local:%s:%s:%s", server.Client, server.Scope, server.Name)
	if server.Project != "" {
		target += ":" + server.Project
	}
	return target
}

func analyzeLocalRules(server clientconfig.Server, pkg *launch.PackageRef, env clientconfig.Env, target string) []Finding {
	var findings []Finding
	if isFilesystemPackage(pkg) && hasBroadFilesystemArgument(server.Args, env.Home) {
		findings = append(findings, NewFinding(
			"mcp/broad-filesystem-scope", "Full filesystem or home directory exposed",
			SeverityHigh, "filesystem", "The filesystem server can access a broad filesystem scope.",
			"Restrict access to the smallest directory required for the task.", target+"#filesystem"))
	}
	for _, arg := range server.Args {
		if isSensitivePath(arg, env.Home) {
			findings = append(findings, NewFinding(
				"mcp/sensitive-path", "Sensitive directory exposed to MCP server",
				SeverityHigh, "filesystem", "A server argument grants access to a directory containing credentials or system configuration.",
				"Remove the sensitive path and grant access only to non-sensitive project files.", target+"#path"))
			break
		}
	}
	if pkg != nil && pkg.Ecosystem == "docker" && hasContainerEscape(server.Args) {
		findings = append(findings, NewFinding(
			"mcp/container-escape", "Container configuration permits host compromise",
			SeverityCritical, "privilege", "Privileged mode or a sensitive host mount can allow a container to control the host.",
			"Remove privileged mode and mounts of the container socket or host root.", target+"#container"))
	}
	if isShellCommand(server.Command, server.Args, pkg) {
		findings = append(findings, NewFinding(
			"mcp/shell-command", "MCP server is launched through a shell command",
			SeverityMedium, "execution", "Shell interpretation can introduce command injection and obscure the executed program.",
			"Launch the executable directly with a fixed argument list.", target+"#shell"))
	}
	return findings
}

func isFilesystemPackage(pkg *launch.PackageRef) bool {
	return pkg != nil && (pkg.Name == "mcp-server-filesystem" || pkg.Name == "@modelcontextprotocol/server-filesystem")
}

func hasBroadFilesystemArgument(args []string, home string) bool {
	for _, arg := range args {
		value := argumentValue(arg)
		normalized := normalizePath(value, home)
		if normalized == "/" || normalized == normalizePath(home, home) || len(normalized) == 3 && normalized[1] == ':' && normalized[2] == '/' {
			return true
		}
	}
	return false
}

func isSensitivePath(arg, home string) bool {
	value := normalizePath(argumentValue(arg), home)
	sensitive := []string{"/etc", normalizePath("~/.ssh", home), normalizePath("~/.aws", home), normalizePath("~/.gnupg", home), normalizePath("~/.kube", home)}
	for _, candidate := range sensitive {
		if value == candidate || strings.HasPrefix(value, strings.TrimSuffix(candidate, "/")+"/") {
			return true
		}
	}
	return false
}

func argumentValue(arg string) string {
	if before, after, ok := strings.Cut(arg, "="); ok && strings.HasPrefix(before, "-") {
		return after
	}
	return arg
}

func normalizePath(value, home string) string {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\\", "/"))
	if value == "~" {
		value = home
	} else if strings.HasPrefix(value, "~/") {
		value = strings.TrimSuffix(home, "/") + "/" + strings.TrimPrefix(value, "~/")
	}
	if value == "" {
		return ""
	}
	value = path.Clean(value)
	if value == "/" {
		return value
	}
	return strings.TrimSuffix(value, "/")
}

func hasContainerEscape(args []string) bool {
	for i, arg := range args {
		if arg == "--privileged" || strings.Contains(arg, "docker.sock") {
			return true
		}
		if strings.HasPrefix(arg, "--volume=") || strings.HasPrefix(arg, "--mount=") || arg == "-v" || arg == "--volume" || arg == "--mount" {
			value := argumentValue(arg)
			if value == arg && i+1 < len(args) {
				value = args[i+1]
			}
			for _, part := range strings.Split(value, ",") {
				part = strings.TrimPrefix(strings.TrimPrefix(part, "source="), "src=")
				if normalizePath(part, "") == "/" || strings.HasPrefix(part, "/:") {
					return true
				}
			}
		}
	}
	return false
}

func isShellCommand(command string, args []string, pkg *launch.PackageRef) bool {
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(path.Base(strings.ReplaceAll(command, "\\", "/")), ".exe"), ".cmd"))
	isShell := map[string]bool{"sh": true, "bash": true, "zsh": true, "fish": true, "cmd": true, "powershell": true, "pwsh": true}[base]
	if !isShell {
		return false
	}
	for _, arg := range args {
		if arg == "-c" || strings.EqualFold(arg, "/c") || strings.EqualFold(arg, "-Command") {
			return !(base == "cmd" && pkg != nil)
		}
	}
	return false
}

func safeRemoteURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	if _, ok := secrets.Detect("", u.Path); ok {
		u.Path = "/****"
		u.RawPath = ""
	}
	return u.String()
}

func worseGrade(candidate, current string) bool {
	return current == "" || gradeRank(candidate) > gradeRank(current)
}

func gradeRank(grade string) int {
	return map[string]int{"": 0, "A": 1, "B": 2, "C": 3, "D": 4, "F": 5}[grade]
}
