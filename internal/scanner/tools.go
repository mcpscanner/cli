package scanner

import (
	"regexp"
	"strings"
)

var (
	reFilesystem    = regexp.MustCompile(`(?i)file|read|write|directory|folder|path|fs|filesystem`)
	reCodeExec      = regexp.MustCompile(`(?i)exec|execute|shell|bash|command|run|terminal|code`)
	reDatabase      = regexp.MustCompile(`(?i)sql|query|database|db|table|select|insert|mongo`)
	reNetwork       = regexp.MustCompile(`(?i)http|fetch|request|url|web|api|curl|wget|network`)
	reWriteCapable  = regexp.MustCompile(`(?i)write|create|edit|delete|modify|update|put|post`)
	rePathParam     = regexp.MustCompile(`(?i)path|file|dir|folder|filename`)
	reURLParam      = regexp.MustCompile(`(?i)url|uri|endpoint|href|link`)
)

type MCPTool struct {
	Name        string
	Description string
	InputSchema MCPSchema
}

type MCPSchema struct {
	Properties map[string]MCPProperty `json:"properties"`
}

type MCPProperty struct {
	Type        string `json:"type"`
	Description string `json:"description"`
	MaxLength   *int   `json:"maxLength,omitempty"`
	Pattern     string `json:"pattern,omitempty"`
	Enum        []any  `json:"enum,omitempty"`
}

func IsFilesystemTool(name, desc string) bool {
	return reFilesystem.MatchString(name + " " + desc)
}

func IsCodeExecTool(name, desc string) bool {
	return reCodeExec.MatchString(name + " " + desc)
}

func IsDatabaseTool(name, desc string) bool {
	return reDatabase.MatchString(name + " " + desc)
}

func IsNetworkTool(name, desc string) bool {
	return reNetwork.MatchString(name + " " + desc)
}

func HasWriteCapability(name, desc string) bool {
	return reWriteCapable.MatchString(name + " " + desc)
}

func IsPathParam(name string, prop MCPProperty) bool {
	return rePathParam.MatchString(name + " " + prop.Description)
}

func IsURLParam(name string, prop MCPProperty) bool {
	return reURLParam.MatchString(name + " " + prop.Description)
}

func AssessToolRisk(tool MCPTool) string {
	name := tool.Name
	desc := strings.ToLower(tool.Description)

	if IsCodeExecTool(name, desc) {
		return "critical"
	}
	if IsDatabaseTool(name, desc) {
		return "high"
	}
	if IsFilesystemTool(name, desc) && HasWriteCapability(name, desc) {
		return "high"
	}
	if IsFilesystemTool(name, desc) {
		return "medium"
	}
	if IsNetworkTool(name, desc) {
		return "medium"
	}
	return "low"
}

const MaxTools = 500

func NormalizeTool(raw map[string]any) *MCPTool {
	name, _ := raw["name"].(string)
	if name == "" {
		name = "unknown"
	}
	desc, _ := raw["description"].(string)

	schema, _ := raw["inputSchema"].(map[string]any)
	propsRaw, _ := schema["properties"].(map[string]any)

	props := make(map[string]MCPProperty)
	for k, v := range propsRaw {
		propMap, ok := v.(map[string]any)
		if !ok {
			continue
		}
		prop := MCPProperty{}
		if t, ok := propMap["type"].(string); ok {
			prop.Type = t
		}
		if d, ok := propMap["description"].(string); ok {
			prop.Description = d
		}
		if p, ok := propMap["pattern"].(string); ok {
			prop.Pattern = p
		}
		if ml, ok := propMap["maxLength"].(float64); ok {
			v := int(ml)
			prop.MaxLength = &v
		}
		if e, ok := propMap["enum"].([]any); ok {
			prop.Enum = e
		}
		props[k] = prop
	}

	return &MCPTool{
		Name:        name,
		Description: desc,
		InputSchema: MCPSchema{Properties: props},
	}
}

func NormalizeTools(rawTools []any) []MCPTool {
	var tools []MCPTool
	for _, raw := range rawTools {
		rawMap, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if tool := NormalizeTool(rawMap); tool != nil {
			tools = append(tools, *tool)
		}
	}
	if len(tools) > MaxTools {
		tools = tools[:MaxTools]
	}
	return tools
}
