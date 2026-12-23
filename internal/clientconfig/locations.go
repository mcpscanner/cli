package clientconfig

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

type Env struct {
	GOOS   string
	Home   string
	Getenv func(string) string
	FS     fs.FS
}

type nativeFS struct{}

func (nativeFS) Open(name string) (fs.File, error) {
	if len(name) < 2 || name[1] != ':' {
		name = "/" + name
	}
	return os.Open(filepath.FromSlash(name))
}

type Server struct {
	Name      string            `json:"name"`
	Client    string            `json:"client"`
	Scope     string            `json:"scope"`
	Source    string            `json:"source"`
	Project   string            `json:"project,omitempty"`
	Transport string            `json:"transport"`
	Command   string            `json:"command,omitempty"`
	Args      []string          `json:"-"`
	Env       map[string]string `json:"-"`
	URL       string            `json:"-"`
	Headers   map[string]string `json:"-"`
	Disabled  bool              `json:"disabled"`
}

type Warning struct {
	Source  string `json:"source"`
	Message string `json:"message"`
}

type Result struct {
	Servers  []Server  `json:"servers"`
	Warnings []Warning `json:"warnings"`
}

type location struct {
	client  string
	scope   string
	source  string
	project string
	key     string
	format  string
}

func Discover(env Env, projects []string) Result {
	if env.Getenv == nil {
		env.Getenv = os.Getenv
	}
	if env.FS == nil {
		env.FS = nativeFS{}
	}
	reader := configReader{env: env, seen: make(map[string]struct{}), fileInfos: make(map[string]fs.FileInfo)}
	var result Result
	for _, loc := range locations(env) {
		reader.read(loc, &result)
	}
	for _, project := range projects {
		for _, loc := range projectLocations(project) {
			reader.read(loc, &result)
		}
	}
	return result
}

func locations(env Env) []location {
	home := cleanPath(env.Home)
	configDir := home + "/.config"
	appSupport := home + "/Library/Application Support"
	managed := "/Library/Application Support/ClaudeCode/managed-mcp.json"
	if env.GOOS == "windows" {
		configDir = env.Getenv("APPDATA")
		if configDir == "" {
			configDir = home + "/AppData/Roaming"
		}
		appSupport = configDir
		managed = "C:/Program Files/ClaudeCode/managed-mcp.json"
	} else if env.GOOS == "linux" {
		appSupport = configDir
		managed = "/etc/claude-code/managed-mcp.json"
	}
	claudeDir := env.Getenv("CLAUDE_CONFIG_DIR")
	if claudeDir == "" {
		claudeDir = home
	}
	copilotHome := env.Getenv("COPILOT_HOME")
	if copilotHome == "" {
		copilotHome = home + "/.copilot"
	}
	codexHome := env.Getenv("CODEX_HOME")
	if codexHome == "" {
		codexHome = home + "/.codex"
	}
	clineCLI := env.Getenv("CLINE_MCP_SETTINGS_PATH")
	if clineCLI == "" {
		clineCLI = home + "/.cline/data/settings/cline_mcp_settings.json"
	}

	locs := []location{
		{client: "claude-desktop", scope: "user", source: appSupport + "/Claude/claude_desktop_config.json", key: "mcpServers", format: "json"},
		{client: "claude-code", scope: "user", source: cleanPath(claudeDir) + "/.claude.json", key: "mcpServers", format: "json"},
		{client: "claude-code", scope: "managed", source: managed, key: "mcpServers", format: "json"},
		{client: "cursor", scope: "user", source: home + "/.cursor/mcp.json", key: "mcpServers", format: "json"},
		{client: "vscode", scope: "user", source: appSupport + "/Code/User/mcp.json", key: "servers", format: "jsonc"},
		{client: "vscode-insiders", scope: "user", source: appSupport + "/Code - Insiders/User/mcp.json", key: "servers", format: "jsonc"},
		{client: "copilot", scope: "user", source: cleanPath(copilotHome) + "/mcp-config.json", key: "mcpServers", format: "json"},
		{client: "windsurf", scope: "user", source: home + "/.codeium/mcp_config.json", key: "mcpServers", format: "json"},
		{client: "windsurf", scope: "user", source: home + "/.codeium/windsurf/mcp_config.json", key: "mcpServers", format: "json"},
		{client: "gemini", scope: "user", source: home + "/.gemini/settings.json", key: "mcpServers", format: "jsonc"},
		{client: "codex", scope: "user", source: cleanPath(codexHome) + "/config.toml", format: "toml"},
		{client: "zed", scope: "user", source: configDir + "/zed/settings.json", key: "context_servers", format: "jsonc"},
		{client: "cline", scope: "user", source: appSupport + "/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", key: "mcpServers", format: "json"},
		{client: "cline", scope: "user", source: cleanPath(clineCLI), key: "mcpServers", format: "json"},
	}
	return locs
}

func projectLocations(project string) []location {
	project = cleanPath(project)
	return []location{
		{client: "project", scope: "project", source: project + "/.mcp.json", project: project, key: "mcpServers", format: "json"},
		{client: "cursor", scope: "project", source: project + "/.cursor/mcp.json", project: project, key: "mcpServers", format: "json"},
		{client: "vscode", scope: "project", source: project + "/.vscode/mcp.json", project: project, key: "servers", format: "jsonc"},
		{client: "gemini", scope: "project", source: project + "/.gemini/settings.json", project: project, key: "mcpServers", format: "jsonc"},
		{client: "codex", scope: "project", source: project + "/.codex/config.toml", project: project, format: "toml"},
	}
}

func cleanPath(value string) string {
	value = strings.ReplaceAll(value, "\\", "/")
	unc := strings.HasPrefix(value, "//")
	if unc {
		value = strings.TrimPrefix(value, "//")
	}
	value = path.Clean(value)
	if unc {
		value = "//" + strings.TrimPrefix(value, "/")
	}
	if value == "/" {
		return value
	}
	return strings.TrimSuffix(value, "/")
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
