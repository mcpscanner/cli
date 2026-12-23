# mcpscanner

Security scanner for [Model Context Protocol (MCP)](https://modelcontextprotocol.io) servers. Finds vulnerabilities before attackers do.

[![CI](https://github.com/mcpscanner/cli/actions/workflows/ci.yml/badge.svg)](https://github.com/mcpscanner/cli/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mcpscanner/cli?color=2bd4a7)](https://github.com/mcpscanner/cli/releases)
[![License](https://img.shields.io/github/license/mcpscanner/cli?color=blue)](LICENSE)
![Go](https://img.shields.io/github/go-mod/go-version/mcpscanner/cli)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%C2%B7%20Linux%20%C2%B7%20Windows-555)

## What’s new

**Local MCP discovery** is now available: `mcpscanner scan --local` finds configured servers across supported clients and projects, grades each server, and checks for risky packages, exposed credentials, sensitive paths, and container escapes.

The scan is read-only and fully offline: it starts no servers and sends no data. See the [changelog](https://mcpscanner.dev/changelog) for the latest CLI and platform updates.

## Install

```bash
# One-liner (macOS / Linux)
curl -fsSL https://install.mcpscanner.dev/install.sh | sh
```

**Other methods:**

```bash
# Homebrew (macOS / Linux)
brew install mcpscanner/tap/mcpscanner

# From source (requires Go 1.24+)
go install github.com/mcpscanner/cli@latest

# Or download a binary directly from GitHub Releases
# https://github.com/mcpscanner/cli/releases
```

```powershell
# Scoop (Windows)
scoop bucket add mcpscanner https://github.com/mcpscanner/scoop-bucket
scoop install mcpscanner
```

## Usage

```bash
# Discover and assess local MCP client configs (read-only, no network, no server execution)
mcpscanner scan --local

# Include project configs; --project can be repeated
mcpscanner scan --local --project . --project /path/to/other-project

# JSON for automation; exit code 2 when high or critical findings exist
mcpscanner scan --local --format json --fail-on high

# Scan an MCP server
mcpscanner scan https://your-mcp-server.com/mcp

# JSON output
mcpscanner scan https://your-mcp-server.com/mcp --format json

# Save HTML report
mcpscanner scan https://your-mcp-server.com/mcp --format html --output report.html

# With auth token
mcpscanner scan https://your-mcp-server.com/mcp --token "sk-your-token"

# Interactive mode
mcpscanner scan --interactive

# Scan internal/private IPs (disabled by default for safety)
mcpscanner scan http://192.168.1.100:8080/mcp --allow-internal

# Scan a config file (Claude Desktop / Cursor format)
mcpscanner scan --config "$HOME/Library/Application Support/Claude/claude_desktop_config.json"

# Quiet mode (no progress spinner)
mcpscanner scan https://your-mcp-server.com/mcp --no-progress --format json
```

## What it checks

### Tool Analysis
- Tool enumeration via JSON-RPC 2.0 and Streamable HTTP SSE responses
- Tool poisoning detection in descriptions and input schemas
- Misleading `readOnlyHint` / `destructiveHint` detection
- Filesystem, code execution, database, and network tool detection
- Path and URL parameter identification
- Input validation analysis (missing constraints)
- Excessive tool exposure (>20 tools)

### Authentication
- Unauthenticated access detection
- Default/weak credential testing (test, admin, password, etc.)

### Transport Security
- Missing TLS (plain HTTP)
- CORS misconfiguration (wildcard, origin reflection)
- Origin validation and DNS-rebinding protection

### Active Probing
- Path traversal (../../etc/passwd)
- Command injection (; id, | whoami)
- SQL injection (non-destructive boolean and SELECT probes)
- SSRF (cloud metadata endpoints)
- Prompt injection reflection

### Rate Limiting
- Burst request testing (20 rapid requests)

### Configuration Analysis
- npm, PyPI and Docker package resolution with exact-version/digest checks
- Official and legacy high-risk filesystem package detection
- Hardcoded credentials in environment variables, arguments, headers and remote URLs
- Plain-HTTP detection for remote servers (loopback excepted)
- Secret values are never included in reports
- Config scans support `text` and `json`; unsupported formats fail before scanning

### Local Client Analysis
- Claude Desktop/Code, Cursor, VS Code, Copilot, Windsurf, Gemini CLI, Codex, Zed and Cline discovery
- JSON, JSONC and TOML configs, project scopes and disabled servers
- Per-server scores and a worst-active-server overall grade
- Sensitive filesystem paths, broad filesystem access, container escapes and shell commands
- No processes are started, no network requests are made, and config files are never modified
- Secret values are omitted from text, JSON, warnings and error output

### Self-Protection
- SSRF guard blocks scanning internal IPs, loopback, link-local, and cloud metadata endpoints
- Response size cap (10 MB)
- Tool count cap (500), active probe cap (30 tools), overall deadline and request budget
- No-redirect policy
- Defensive schema normalization

## Scoring

```
Score = 100 - (Critical x 40) - (High x 15) - (Medium x 5) - (Low x 1)

A = 90+  |  B = 80+  |  C = 70+  |  D = 50+  |  F = <50
```

## Output Formats

| Format | Flag | Description |
|--------|------|-------------|
| Text | `--format text` | Human-readable terminal output (default) |
| JSON | `--format json` | Structured JSON for CI/CD integration |
| HTML | `--format html` | Standalone HTML report with dark theme |

## Flags

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--format` | `-f` | `text` | Output format: text, json, html |
| `--output` | `-o` | stdout | Write report to file |
| `--timeout` | `-t` | `60` | HTTP timeout in seconds |
| `--token` | | | Auth token (sent as Bearer) |
| `--config` | `-c` | | Scan MCP server config file (mcpServers JSON) |
| `--no-progress` | | `false` | Disable live progress display |
| `--interactive` | `-i` | `false` | Interactive mode |
| `--allow-internal` | | `false` | Allow scanning private IPs |
| `--local` | | `false` | Read local client configs without network or server execution |
| `--project` | | | Include project configs; repeatable, requires `--local` |
| `--fail-on` | | | Exit 2 at threshold: critical, high, medium, low |
| `--verbose` | `-v` | `false` | Show descriptions and remediation for all findings |

Local scans support text and JSON. `--local` cannot be combined with a URL, `--config`, `--interactive`, `--token` or `--allow-internal`.

## Development

```bash
# Run tests
go test ./...

# Run tests with race detector
go test -race ./...

# Build
go build -o mcpscanner .

# Vet
go vet ./...
```

## License

Apache 2.0 — see [LICENSE](LICENSE).

## About

**MCP Scanner CLI** is the open-source command-line interface for [MCP Scanner](https://mcpscanner.dev), built by [codelake Technologies LLC](https://codelake.dev) (an Akyros Labs brand).

Visit [mcpscanner.dev](https://mcpscanner.dev).
