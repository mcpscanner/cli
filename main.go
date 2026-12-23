package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/spf13/cobra"
)

var version = "dev"

const banner = `
 __  __  ____ ____    ____
|  \/  |/ ___|  _ \  / ___|  ___ __ _ _ __  _ __   ___ _ __
| |\/| | |   | |_) | \___ \ / __/ _` + "`" + ` | '_ \| '_ \ / _ \ '__|
| |  | | |___|  __/   ___) | (_| (_| | | | | | | |  __/ |
|_|  |_|\____|_|     |____/ \___\__,_|_| |_|_| |_|\___|_|
`

func main() {
	root := &cobra.Command{
		Use:           "mcpscanner",
		Short:         "MCP Scanner — Security scanner for MCP servers",
		Long:          banner + "MCP Scanner — finds vulnerabilities in Model Context Protocol (MCP) servers.\nhttps://mcpscanner.dev",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.Version = version
	root.SetVersionTemplate(fmt.Sprintf(
		banner+"MCP Scanner {{.Version}}\nGo        %s\nOS/Arch   %s/%s\n\nCopyright 2026 codelake Technologies LLC, an Akyros Labs brand\nLicense:  Apache 2.0\nWebsite:  https://mcpscanner.dev\n",
		runtime.Version(), runtime.GOOS, runtime.GOARCH,
	))

	root.AddCommand(newInfoCmd())
	root.AddCommand(newScanCmd())

	if err := root.Execute(); err != nil {
		var exit *exitError
		if !errors.As(err, &exit) {
			fmt.Fprintln(os.Stderr, "Error:", err)
		}
		if errors.As(err, &exit) {
			os.Exit(exit.code)
		}
		os.Exit(1)
	}
}

func newInfoCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "info",
		Short: "Show build info and supported security checks",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Print(banner)
			fmt.Printf("MCP Scanner %s\n", version)
			fmt.Printf("Go        %s\n", runtime.Version())
			fmt.Printf("OS/Arch   %s/%s\n", runtime.GOOS, runtime.GOARCH)
			fmt.Println()
			fmt.Println("Copyright 2026 codelake Technologies LLC, an Akyros Labs brand")
			fmt.Println("License:   Apache 2.0")
			fmt.Println("Website:   https://mcpscanner.dev")
			fmt.Println()
			fmt.Println("Supported security checks:")
			fmt.Println("  - Local client config discovery (read-only, no network or server execution)")
			fmt.Println("  - Local secrets, transport, package, filesystem, and container checks")
			fmt.Println("  - Tool enumeration via JSON-RPC 2.0")
			fmt.Println("  - Filesystem/code-exec/database/network tool detection")
			fmt.Println("  - Path/URL parameter detection")
			fmt.Println("  - Input validation analysis")
			fmt.Println("  - Authentication testing (no-auth, default credentials)")
			fmt.Println("  - Transport security (TLS, CORS, Origin/DNS rebinding)")
			fmt.Println("  - Tool poisoning and misleading safety annotations")
			fmt.Println("  - Path traversal probing")
			fmt.Println("  - Command injection probing")
			fmt.Println("  - SQL injection probing")
			fmt.Println("  - SSRF probing")
			fmt.Println("  - Prompt injection reflection")
			fmt.Println("  - Rate limiting detection")
			fmt.Println("  - SSRF guard (blocks scanning internal IPs)")
		},
	}
}
