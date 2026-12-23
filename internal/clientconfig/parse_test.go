package clientconfig

import (
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"
)

func TestParseJSONCRespectsStrings(t *testing.T) {
	input := []byte(`{
		// server comment
		"servers": {
			"docs": {
				"url": "https://example.com/mcp", // inline comment
				"command": "node", "args":["const x = ',}'"], "env":{}},
			},
	}`)
	clean := stripJSONC(input)
	var value any
	if err := json.Unmarshal(clean, &value); err != nil {
		t.Fatalf("invalid cleaned JSON: %v: %s", err, clean)
	}
	result := Discover(testEnv(fstest.MapFS{"home/.config/Code/User/mcp.json": &fstest.MapFile{Data: input}}), nil)
	if len(result.Warnings) != 0 || len(result.Servers) != 1 {
		t.Fatalf("unexpected result: %#v", result)
	}
	server := result.Servers[0]
	if server.URL != "https://example.com/mcp" || server.Command != "node" || server.Args[0] != "const x = ',}'" {
		t.Fatalf("incorrect server: %#v", server)
	}
}

func TestParseZedCommandObject(t *testing.T) {
	result := Discover(testEnv(fstest.MapFS{
		"home/.config/zed/settings.json": &fstest.MapFile{Data: []byte(`{"context_servers":{"one":{"command":{"path":"node","args":["server.js"],"env":{"PORT":"3000"}},"disabled":true}}}`)},
	}), nil)
	if len(result.Servers) != 1 || result.Servers[0].Command != "node" || !result.Servers[0].Disabled || result.Servers[0].Env["PORT"] != "3000" {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestParseCodexRemoteServer(t *testing.T) {
	result := Discover(testEnv(fstest.MapFS{
		"home/.codex/config.toml": &fstest.MapFile{Data: []byte(`[mcp_servers.remote]
url = "https://example.com/mcp"
http_headers = { Accept = "application/json" }
bearer_token_env_var = "MCP_TOKEN"
disabled = true
`)},
	}), nil)
	if len(result.Warnings) != 0 || len(result.Servers) != 1 {
		t.Fatalf("unexpected result: %#v", result)
	}
	server := result.Servers[0]
	if server.Transport != "http" || !server.Disabled || server.Headers["Accept"] != "application/json" || server.Headers["Authorization"] != "${MCP_TOKEN}" {
		t.Fatalf("unexpected server: %#v", server)
	}
}

func TestInvalidServerDoesNotDiscardFile(t *testing.T) {
	result := Discover(testEnv(fstest.MapFS{
		"home/.cursor/mcp.json": &fstest.MapFile{Data: []byte(`{"mcpServers":{"bad":{"command":"node","args":"not-an-array"},"good":{"command":"node"}}}`)},
	}), nil)
	if len(result.Servers) != 1 || result.Servers[0].Name != "good" || len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0].Message, `server "bad"`) {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestFileSafetyChecks(t *testing.T) {
	t.Run("too large", func(t *testing.T) {
		result := Discover(testEnv(fstest.MapFS{"home/.cursor/mcp.json": &fstest.MapFile{Data: make([]byte, maxConfigSize+1)}}), nil)
		if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0].Message, "10 MB") {
			t.Fatalf("unexpected result: %#v", result)
		}
	})
	t.Run("not regular", func(t *testing.T) {
		result := Discover(testEnv(fstest.MapFS{"home/.cursor/mcp.json/child": &fstest.MapFile{Data: []byte("x")}}), nil)
		if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0].Message, "not a regular file") {
			t.Fatalf("unexpected result: %#v", result)
		}
	})
	t.Run("BOM", func(t *testing.T) {
		data := append([]byte{0xef, 0xbb, 0xbf}, []byte(`{"mcpServers":{"ok":{"command":"node"}}}`)...)
		result := Discover(testEnv(fstest.MapFS{"home/.cursor/mcp.json": &fstest.MapFile{Data: data}}), nil)
		if len(result.Servers) != 1 || len(result.Warnings) != 0 {
			t.Fatalf("unexpected result: %#v", result)
		}
	})
	t.Run("UNC", func(t *testing.T) {
		result := Discover(testEnv(fstest.MapFS{}), []string{`\\server\share`})
		if len(result.Warnings) != 5 || !strings.Contains(result.Warnings[0].Message, "UNC") {
			t.Fatalf("unexpected result: %#v", result)
		}
	})
}
