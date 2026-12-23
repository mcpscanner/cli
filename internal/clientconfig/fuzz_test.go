package clientconfig

import (
	"testing"
	"testing/fstest"

	"github.com/mcpscanner/cli/internal/launch"
)

func FuzzJSONC(f *testing.F) {
	f.Add([]byte(`{"url":"https://example.com",// comment
"items":[1,2,],}`))
	f.Fuzz(func(t *testing.T, input []byte) {
		stripJSONC(input)
	})
}

func FuzzParseConfig(f *testing.F) {
	f.Add(`{"mcpServers":{"server":{"command":"npx","args":["package"]}}}`)
	f.Fuzz(func(t *testing.T, input string) {
		Discover(testEnv(fstest.MapFS{"home/.cursor/mcp.json": &fstest.MapFile{Data: []byte(input)}}), nil)
	})
}

func FuzzResolvePackage(f *testing.F) {
	f.Add("npx", "@scope/package@1.2.3")
	f.Fuzz(func(t *testing.T, command, arg string) {
		launch.ResolvePackage(command, []string{arg})
	})
}
