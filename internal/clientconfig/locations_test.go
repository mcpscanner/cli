package clientconfig

import (
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
)

func TestDiscoverFindsEveryClientOnEveryOS(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			env := Env{GOOS: goos, Home: "/home/test", Getenv: func(string) string { return "" }}
			files := fstest.MapFS{}
			for _, loc := range locations(env) {
				contents := `{"mcpServers":{"test":{"command":"npx","args":["example"]}},"servers":{"test":{"command":"npx"}},"context_servers":{"test":{"command":"node"}}}`
				if loc.format == "toml" {
					contents = "[mcp_servers.test]\ncommand = 'uvx'\nargs = ['example']\n"
				}
				files[fsPath(loc.source)] = &fstest.MapFile{Data: []byte(contents)}
			}
			env.FS = files
			result := Discover(env, nil)
			if len(result.Warnings) != 0 {
				t.Fatalf("unexpected warnings: %#v", result.Warnings)
			}
			if got, want := len(result.Servers), len(locations(env)); got != want {
				t.Fatalf("got %d servers, want %d", got, want)
			}
		})
	}
}

func TestDiscoverHonorsEnvironmentLocations(t *testing.T) {
	values := map[string]string{
		"APPDATA": "D:/Roaming", "CLAUDE_CONFIG_DIR": "D:/claude",
		"COPILOT_HOME": "D:/copilot", "CODEX_HOME": "D:/codex",
		"CLINE_MCP_SETTINGS_PATH": "D:/cline/mcp.json",
	}
	env := Env{GOOS: "windows", Home: "C:/Users/test", Getenv: func(key string) string { return values[key] }, FS: fstest.MapFS{}}
	paths := make(map[string]bool)
	for _, loc := range locations(env) {
		paths[loc.source] = true
	}
	for _, expected := range []string{"D:/Roaming/Code/User/mcp.json", "D:/claude/.claude.json", "D:/copilot/mcp-config.json", "D:/codex/config.toml", "D:/cline/mcp.json"} {
		if !paths[expected] {
			t.Errorf("missing location %s", expected)
		}
	}
}

func TestDiscoverProjectsAndBrokenFiles(t *testing.T) {
	env := testEnv(fstest.MapFS{
		"home/.cursor/mcp.json":  &fstest.MapFile{Data: []byte(`{"mcpServers": {broken}`)},
		"work/.mcp.json":         &fstest.MapFile{Data: []byte(`{"mcpServers":{"project":{"command":"npx","args":["one"]}}}`)},
		"other/.cursor/mcp.json": &fstest.MapFile{Data: []byte(`{"mcpServers":{"cursor-project":{"command":"npx","args":["two"]}}}`)},
	})
	result := Discover(env, []string{"/work", "/other"})
	if len(result.Servers) != 2 {
		t.Fatalf("got %d servers, want 2: %#v", len(result.Servers), result.Servers)
	}
	if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0].Message, "invalid JSON") {
		t.Fatalf("unexpected warnings: %#v", result.Warnings)
	}
	if result.Servers[0].Project != "/work" || result.Servers[1].Project != "/other" {
		t.Fatalf("project metadata missing: %#v", result.Servers)
	}
}

func TestDiscoverClaudeLocalProjectsAndAutomaticProjectConfig(t *testing.T) {
	env := testEnv(fstest.MapFS{
		"home/.claude.json": &fstest.MapFile{Data: []byte(`{
			"mcpServers":{"user":{"command":"npx"}},
			"projects":{"/repo":{"mcpServers":{"local":{"command":"node"}}}}
		}`)},
		"repo/.mcp.json": &fstest.MapFile{Data: []byte(`{"mcpServers":{"project":{"command":"uvx"}}}`)},
	})
	result := Discover(env, nil)
	if len(result.Servers) != 3 || len(result.Warnings) != 0 {
		t.Fatalf("unexpected result: %#v", result)
	}
	for _, scope := range []string{"user", "local", "project"} {
		found := false
		for _, server := range result.Servers {
			found = found || server.Scope == scope
		}
		if !found {
			t.Errorf("missing %s server", scope)
		}
	}
}

func TestDiscoverClaudeProjectLimit(t *testing.T) {
	var projects strings.Builder
	projects.WriteString(`{"projects":{`)
	for i := 0; i < 501; i++ {
		if i > 0 {
			projects.WriteByte(',')
		}
		fmt.Fprintf(&projects, `"/project-%03d":{"mcpServers":{}}`, i)
	}
	projects.WriteString(`}}`)
	result := Discover(testEnv(fstest.MapFS{"home/.claude.json": &fstest.MapFile{Data: []byte(projects.String())}}), nil)
	if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0].Message, "first 500") {
		t.Fatalf("unexpected warnings: %#v", result.Warnings)
	}
}

func testEnv(files fstest.MapFS) Env {
	return Env{GOOS: "linux", Home: "/home", Getenv: func(string) string { return "" }, FS: files}
}
