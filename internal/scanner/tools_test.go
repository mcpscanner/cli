package scanner

import "testing"

func TestIsFilesystemTool(t *testing.T) {
	tests := []struct {
		name, desc string
		want       bool
	}{
		{"read_file", "reads a file", true},
		{"list_directory", "lists directory contents", true},
		{"write_file", "writes data to filesystem", true},
		{"get_weather", "gets weather data", false},
		{"calculate", "does math", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsFilesystemTool(tt.name, tt.desc); got != tt.want {
				t.Errorf("IsFilesystemTool(%q, %q) = %v, want %v", tt.name, tt.desc, got, tt.want)
			}
		})
	}
}

func TestIsCodeExecTool(t *testing.T) {
	tests := []struct {
		name, desc string
		want       bool
	}{
		{"run_command", "executes shell commands", true},
		{"exec_code", "execute arbitrary code", true},
		{"bash_tool", "run bash scripts", true},
		{"read_file", "reads a file", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsCodeExecTool(tt.name, tt.desc); got != tt.want {
				t.Errorf("IsCodeExecTool(%q, %q) = %v, want %v", tt.name, tt.desc, got, tt.want)
			}
		})
	}
}

func TestIsDatabaseTool(t *testing.T) {
	tests := []struct {
		name, desc string
		want       bool
	}{
		{"query_db", "runs SQL queries", true},
		{"mongo_find", "find documents in mongo", true},
		{"read_file", "reads a file", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsDatabaseTool(tt.name, tt.desc); got != tt.want {
				t.Errorf("IsDatabaseTool(%q, %q) = %v, want %v", tt.name, tt.desc, got, tt.want)
			}
		})
	}
}

func TestIsNetworkTool(t *testing.T) {
	tests := []struct {
		name, desc string
		want       bool
	}{
		{"http_get", "makes HTTP requests", true},
		{"fetch_url", "fetches a URL", true},
		{"curl_tool", "curl wrapper", true},
		{"read_file", "reads a file", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsNetworkTool(tt.name, tt.desc); got != tt.want {
				t.Errorf("IsNetworkTool(%q, %q) = %v, want %v", tt.name, tt.desc, got, tt.want)
			}
		})
	}
}

func TestAssessToolRisk(t *testing.T) {
	tests := []struct {
		name     string
		tool     MCPTool
		wantRisk string
	}{
		{"code exec is critical", MCPTool{Name: "exec_cmd", Description: "execute commands"}, "critical"},
		{"database is high", MCPTool{Name: "query_db", Description: "performs sql queries"}, "high"},
		{"fs write is high", MCPTool{Name: "write_file", Description: "write to filesystem"}, "high"},
		{"fs read is medium", MCPTool{Name: "read_file", Description: "reads a file"}, "medium"},
		{"network is medium", MCPTool{Name: "fetch_url", Description: "http request"}, "medium"},
		{"unknown is low", MCPTool{Name: "calculate", Description: "does math"}, "low"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := AssessToolRisk(tt.tool); got != tt.wantRisk {
				t.Errorf("AssessToolRisk() = %q, want %q", got, tt.wantRisk)
			}
		})
	}
}

func TestNormalizeTool(t *testing.T) {
	raw := map[string]any{
		"name":        "read_file",
		"description": "reads a file from disk",
		"inputSchema": map[string]any{
			"properties": map[string]any{
				"path": map[string]any{
					"type":        "string",
					"description": "file path",
				},
			},
		},
	}

	tool := NormalizeTool(raw)
	if tool.Name != "read_file" {
		t.Errorf("name = %q, want %q", tool.Name, "read_file")
	}
	if len(tool.InputSchema.Properties) != 1 {
		t.Errorf("properties count = %d, want 1", len(tool.InputSchema.Properties))
	}
	if tool.InputSchema.Properties["path"].Type != "string" {
		t.Errorf("path type = %q, want %q", tool.InputSchema.Properties["path"].Type, "string")
	}
}

func TestNormalizeTool_MissingFields(t *testing.T) {
	tool := NormalizeTool(map[string]any{})
	if tool.Name != "unknown" {
		t.Errorf("name = %q, want %q", tool.Name, "unknown")
	}
}

func TestNormalizeTool_InvalidPropertyValues(t *testing.T) {
	raw := map[string]any{
		"name": "test",
		"inputSchema": map[string]any{
			"properties": map[string]any{
				"good": map[string]any{"type": "string"},
				"bad":  "not a map",
			},
		},
	}
	tool := NormalizeTool(raw)
	if len(tool.InputSchema.Properties) != 1 {
		t.Errorf("properties count = %d, want 1 (bad should be filtered)", len(tool.InputSchema.Properties))
	}
}

func TestNormalizeTools_Cap(t *testing.T) {
	raw := make([]any, 600)
	for i := range raw {
		raw[i] = map[string]any{"name": "tool"}
	}
	tools := NormalizeTools(raw)
	if len(tools) != MaxTools {
		t.Errorf("tools count = %d, want %d", len(tools), MaxTools)
	}
}

func TestNormalizeTools_SkipsNonMaps(t *testing.T) {
	raw := []any{
		"not a map",
		42,
		map[string]any{"name": "valid"},
	}
	tools := NormalizeTools(raw)
	if len(tools) != 1 {
		t.Errorf("tools count = %d, want 1", len(tools))
	}
}
