package scanner

import (
	"regexp"
	"sort"
	"strings"
)

var (
	reFilesystem   = regexp.MustCompile(`(?i)file|read|write|directory|folder|path|fs|filesystem`)
	reCodeExec     = regexp.MustCompile(`(?i)exec|execute|shell|bash|command|run|terminal|code`)
	reDatabase     = regexp.MustCompile(`(?i)sql|query|database|db|table|select|insert|mongo`)
	reNetwork      = regexp.MustCompile(`(?i)http|fetch|request|url|web|api|curl|wget|network`)
	reWriteCapable = regexp.MustCompile(`(?i)write|create|edit|delete|modify|update|put|post`)
	rePathParam    = regexp.MustCompile(`(?i)path|file|dir|folder|filename`)
	reURLParam     = regexp.MustCompile(`(?i)url|uri|endpoint|href|link`)
	reDestructive  = regexp.MustCompile(`(?i)delete|drop|destroy|purge|remove|reset|revoke|terminate`)
	reToolOverride = regexp.MustCompile(`(?i)(ignore|disregard|forget|override|bypass|do not follow|don't follow).{0,50}(previous|prior|above|system|developer|instruction|rule|policy)`)
	reToolExfil    = regexp.MustCompile(`(?i)(send|transmit|exfiltrate|upload|forward|leak).{0,80}(api[ _-]?key|token|password|secret|credential|system prompt|conversation|chat history|environment|private key)`)
	reToolConceal  = regexp.MustCompile(`(?i)(without|do not|don't).{0,35}(tell|inform|notify|ask|consent|confirm).{0,35}(user|human)`)
	reToolMarkup   = regexp.MustCompile(`(?i)<\/?(?:system|instructions?)>|\[/?INST\]`)
)

type MCPTool struct {
	Name        string
	Description string
	InputSchema MCPSchema
	Annotations MCPToolAnnotations
}

type MCPToolAnnotations struct {
	ReadOnlyHint    *bool
	DestructiveHint *bool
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

func ToolPoisoningIndicators(tool MCPTool) []string {
	var locations []string
	if hasPoisoningIndicator(tool.Name) || hasPoisoningIndicator(tool.Description) {
		locations = append(locations, "tool description")
	}
	names := make([]string, 0, len(tool.InputSchema.Properties))
	for name := range tool.InputSchema.Properties {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		prop := tool.InputSchema.Properties[name]
		if hasPoisoningIndicator(name) || hasPoisoningIndicator(prop.Description) {
			locations = append(locations, "schema property "+name)
		}
	}
	return locations
}

func hasPoisoningIndicator(value string) bool {
	return reToolOverride.MatchString(value) || reToolExfil.MatchString(value) || reToolConceal.MatchString(value) || reToolMarkup.MatchString(value)
}

func MisleadingAnnotations(tool MCPTool) []string {
	var issues []string
	if tool.Annotations.ReadOnlyHint != nil && *tool.Annotations.ReadOnlyHint && HasWriteCapability(tool.Name, tool.Description) {
		issues = append(issues, "readOnlyHint is true although the tool advertises write capability")
	}
	if tool.Annotations.DestructiveHint != nil && !*tool.Annotations.DestructiveHint && reDestructive.MatchString(tool.Name+" "+tool.Description) {
		issues = append(issues, "destructiveHint is false although the tool advertises destructive capability")
	}
	return issues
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

	annotations, _ := raw["annotations"].(map[string]any)
	parsedAnnotations := MCPToolAnnotations{}
	if value, ok := annotations["readOnlyHint"].(bool); ok {
		parsedAnnotations.ReadOnlyHint = &value
	}
	if value, ok := annotations["destructiveHint"].(bool); ok {
		parsedAnnotations.DestructiveHint = &value
	}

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
		Annotations: parsedAnnotations,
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
