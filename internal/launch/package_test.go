package launch

import "testing"

func TestResolvePackage(t *testing.T) {
	tests := []struct {
		name        string
		command     string
		args        []string
		ecosystem   string
		packageName string
		version     string
		pinned      bool
	}{
		{name: "npm scoped unpinned", command: "npx", args: []string{"-y", "@acme/mcp", "/data/@2024"}, ecosystem: "npm", packageName: "@acme/mcp"},
		{name: "npm scoped pinned", command: "/opt/homebrew/bin/npx", args: []string{"@acme/mcp@1.2.3"}, ecosystem: "npm", packageName: "@acme/mcp", version: "1.2.3", pinned: true},
		{name: "npm latest", command: "npx.cmd", args: []string{"@acme/mcp@latest"}, ecosystem: "npm", packageName: "@acme/mcp", version: "latest"},
		{name: "bunx", command: "bunx", args: []string{"mcp-server-filesystem@2.0.0"}, ecosystem: "npm", packageName: "mcp-server-filesystem", version: "2.0.0", pinned: true},
		{name: "pnpm", command: "pnpm", args: []string{"dlx", "@acme/mcp@^1.0.0"}, ecosystem: "npm", packageName: "@acme/mcp", version: "^1.0.0"},
		{name: "uvx", command: "uvx", args: []string{"mcp-server-fetch==1.2.3"}, ecosystem: "pypi", packageName: "mcp-server-fetch", version: "1.2.3", pinned: true},
		{name: "uv tool", command: "uv", args: []string{"tool", "run", "mcp-server-fetch@1.x"}, ecosystem: "pypi", packageName: "mcp-server-fetch", version: "1.x"},
		{name: "pipx", command: "pipx", args: []string{"run", "mcp-server-fetch"}, ecosystem: "pypi", packageName: "mcp-server-fetch"},
		{name: "docker tag is mutable", command: "docker", args: []string{"run", "--rm", "acme/mcp:1.2.3"}, ecosystem: "docker", packageName: "acme/mcp", version: "1.2.3"},
		{name: "docker digest", command: "podman", args: []string{"run", "acme/mcp@sha256:0123456789abcdef"}, ecosystem: "docker", packageName: "acme/mcp", version: "sha256:0123456789abcdef", pinned: true},
		{name: "windows wrapper", command: "cmd", args: []string{"/c", "npx", "-y", "@acme/mcp@1.0.0"}, ecosystem: "npm", packageName: "@acme/mcp", version: "1.0.0", pinned: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ResolvePackage(tt.command, tt.args)
			if got == nil {
				t.Fatal("expected package reference")
			}
			if got.Ecosystem != tt.ecosystem || got.Name != tt.packageName || got.Version != tt.version || got.Pinned != tt.pinned {
				t.Errorf("ResolvePackage() = %#v", got)
			}
		})
	}
}

func TestResolvePackageUnknown(t *testing.T) {
	if got := ResolvePackage("node", []string{"server.js"}); got != nil {
		t.Fatalf("expected nil, got %#v", got)
	}
}
