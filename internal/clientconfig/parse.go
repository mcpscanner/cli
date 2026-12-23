package clientconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/BurntSushi/toml"
)

const maxConfigSize = 10 << 20

type configReader struct {
	env       Env
	seen      map[string]struct{}
	fileInfos map[string]fs.FileInfo
}

func (r *configReader) read(loc location, result *Result) {
	if strings.HasPrefix(loc.source, "//") {
		result.Warnings = append(result.Warnings, Warning{Source: loc.source, Message: "UNC paths are skipped"})
		return
	}
	info, err := fs.Stat(r.env.FS, fsPath(loc.source))
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		warn(result, loc.source, err)
		return
	}
	if !info.Mode().IsRegular() {
		warn(result, loc.source, errors.New("not a regular file"))
		return
	}
	identity := loc.source
	for previous, fileInfo := range r.fileInfos {
		if os.SameFile(info, fileInfo) {
			identity = previous
			break
		}
	}
	if _, ok := r.seen[identity]; ok {
		return
	}
	r.seen[identity] = struct{}{}
	r.fileInfos[loc.source] = info

	file, err := r.env.FS.Open(fsPath(loc.source))
	if err != nil {
		warn(result, loc.source, err)
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, maxConfigSize+1))
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		warn(result, loc.source, err)
		return
	}
	if len(data) > maxConfigSize {
		warn(result, loc.source, errors.New("file exceeds 10 MB"))
		return
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	if loc.format == "toml" {
		r.parseTOML(data, loc, result)
	} else {
		r.parseJSON(data, loc, result)
	}
}

func (r *configReader) parseJSON(data []byte, loc location, result *Result) {
	if loc.format == "jsonc" {
		data = stripJSONC(data)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(data, &document); err != nil {
		warn(result, loc.source, fmt.Errorf("invalid JSON: %w", err))
		return
	}
	if loc.client == "claude-code" && loc.scope == "user" {
		r.parseClaudeProjects(document, loc, result)
	}
	entries, err := rawEntries(document, loc.key)
	if err != nil {
		warn(result, loc.source, err)
		return
	}
	parseEntries(entries, loc, result)
}

func (r *configReader) parseClaudeProjects(document map[string]json.RawMessage, loc location, result *Result) {
	var rawProjects map[string]json.RawMessage
	if raw, ok := document["projects"]; ok {
		if err := json.Unmarshal(raw, &rawProjects); err != nil {
			warn(result, loc.source, errors.New("invalid projects object"))
			return
		}
	}
	projects := sortedKeys(rawProjects)
	if len(projects) > 500 {
		result.Warnings = append(result.Warnings, Warning{Source: loc.source, Message: "project limit reached; only the first 500 projects are scanned"})
		projects = projects[:500]
	}
	for _, project := range projects {
		projectLoc := loc
		projectLoc.scope = "local"
		projectLoc.project = project
		projectLoc.key = ""
		var projectDoc map[string]json.RawMessage
		if err := json.Unmarshal(rawProjects[project], &projectDoc); err != nil {
			warn(result, loc.source, fmt.Errorf("invalid project %q", project))
			continue
		}
		entries, err := rawEntries(projectDoc, "mcpServers")
		if err != nil {
			warn(result, loc.source, fmt.Errorf("project %q: %w", project, err))
			continue
		}
		parseEntries(entries, projectLoc, result)
		r.read(location{client: "project", scope: "project", source: cleanPath(project) + "/.mcp.json", project: project, key: "mcpServers", format: "json"}, result)
	}
}

func (r *configReader) parseTOML(data []byte, loc location, result *Result) {
	var document struct {
		Servers map[string]toml.Primitive `toml:"mcp_servers"`
	}
	metadata, err := toml.Decode(string(data), &document)
	if err != nil {
		warn(result, loc.source, fmt.Errorf("invalid TOML: %w", err))
		return
	}
	for _, name := range sortedKeys(document.Servers) {
		var raw rawTOMLServer
		if err := metadata.PrimitiveDecode(document.Servers[name], &raw); err != nil {
			warn(result, loc.source, fmt.Errorf("server %q: %w", name, err))
			continue
		}
		server, err := raw.server(name, loc)
		if err != nil {
			warn(result, loc.source, fmt.Errorf("server %q: %w", name, err))
			continue
		}
		result.Servers = append(result.Servers, server)
	}
}

func rawEntries(document map[string]json.RawMessage, key string) (map[string]json.RawMessage, error) {
	raw, ok := document[key]
	if !ok {
		return nil, nil
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("invalid %s object", key)
	}
	return entries, nil
}

func parseEntries(entries map[string]json.RawMessage, loc location, result *Result) {
	for _, name := range sortedKeys(entries) {
		var raw rawServer
		decoder := json.NewDecoder(bytes.NewReader(entries[name]))
		if err := decoder.Decode(&raw); err != nil {
			warn(result, loc.source, fmt.Errorf("server %q: %w", name, err))
			continue
		}
		server, err := raw.server(name, loc)
		if err != nil {
			warn(result, loc.source, fmt.Errorf("server %q: %w", name, err))
			continue
		}
		result.Servers = append(result.Servers, server)
	}
}

type rawServer struct {
	Command        json.RawMessage   `json:"command" toml:"command"`
	Args           []string          `json:"args" toml:"args"`
	Env            map[string]string `json:"env" toml:"env"`
	URL            string            `json:"url" toml:"url"`
	ServerURL      string            `json:"serverUrl" toml:"serverUrl"`
	HTTPURL        string            `json:"httpUrl" toml:"httpUrl"`
	Headers        map[string]string `json:"headers" toml:"headers"`
	HTTPHeaders    map[string]string `json:"http_headers" toml:"http_headers"`
	BearerTokenEnv string            `json:"bearer_token_env_var" toml:"bearer_token_env_var"`
	Disabled       bool              `json:"disabled" toml:"disabled"`
}

type rawTOMLServer struct {
	Command        string            `toml:"command"`
	Args           []string          `toml:"args"`
	Env            map[string]string `toml:"env"`
	URL            string            `toml:"url"`
	ServerURL      string            `toml:"serverUrl"`
	HTTPURL        string            `toml:"httpUrl"`
	Headers        map[string]string `toml:"headers"`
	HTTPHeaders    map[string]string `toml:"http_headers"`
	BearerTokenEnv string            `toml:"bearer_token_env_var"`
	Disabled       bool              `toml:"disabled"`
}

func (r rawTOMLServer) server(name string, loc location) (Server, error) {
	command, _ := json.Marshal(r.Command)
	return rawServer{
		Command: command, Args: r.Args, Env: r.Env, URL: r.URL,
		ServerURL: r.ServerURL, HTTPURL: r.HTTPURL, Headers: r.Headers,
		HTTPHeaders: r.HTTPHeaders, BearerTokenEnv: r.BearerTokenEnv, Disabled: r.Disabled,
	}.server(name, loc)
}

func (r rawServer) server(name string, loc location) (Server, error) {
	command, args, env := "", r.Args, r.Env
	if len(r.Command) > 0 && string(r.Command) != "null" {
		if err := json.Unmarshal(r.Command, &command); err != nil {
			if loc.client != "zed" {
				return Server{}, errors.New("command must be a string")
			}
			var object struct {
				Path string            `json:"path"`
				Args []string          `json:"args"`
				Env  map[string]string `json:"env"`
			}
			if err := json.Unmarshal(r.Command, &object); err != nil {
				return Server{}, errors.New("command must be a string or an object")
			}
			command, args, env = object.Path, object.Args, object.Env
		}
	}
	serverURL := r.URL
	if serverURL == "" {
		serverURL = r.ServerURL
	}
	if serverURL == "" {
		serverURL = r.HTTPURL
	}
	headers := r.Headers
	if len(headers) == 0 {
		headers = r.HTTPHeaders
	}
	if r.BearerTokenEnv != "" {
		if headers == nil {
			headers = make(map[string]string)
		}
		headers["Authorization"] = "${" + r.BearerTokenEnv + "}"
	}
	transport := "unknown"
	if command != "" {
		transport = "stdio"
	}
	if serverURL != "" {
		transport = "http"
	}
	return Server{
		Name: name, Client: loc.client, Scope: loc.scope, Source: loc.source,
		Project: loc.project, Transport: transport, Command: command,
		Args: nonNil(args), Env: nonNilMap(env), URL: serverURL,
		Headers: nonNilMap(headers), Disabled: r.Disabled,
	}, nil
}

func fsPath(value string) string {
	value = strings.TrimPrefix(value, "/")
	if len(value) >= 2 && value[1] == ':' {
		return value
	}
	return value
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func nonNilMap(values map[string]string) map[string]string {
	if values == nil {
		return map[string]string{}
	}
	return values
}

func warn(result *Result, source string, err error) {
	result.Warnings = append(result.Warnings, Warning{Source: source, Message: err.Error()})
}
