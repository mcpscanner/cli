package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/mcpscanner/cli/internal/scanner"
)

func TestLocalTextEscapesTerminalControlCharacters(t *testing.T) {
	result := &scanner.LocalScanResult{OverallGrade: "A", GradeCounts: map[string]int{"A": 1}, Servers: []scanner.LocalServerResult{{
		Name: "bad\x1b[31m\u202ename", Client: "cursor", Grade: "A", Source: "/home/test/.cursor/mcp.json",
	}}}
	var output bytes.Buffer
	if err := (&LocalTextReporter{Home: "/home/test"}).ReportLocal(result, &output); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	if strings.Contains(text, "\x1b") || strings.Contains(text, "\u202e") || !strings.Contains(text, `\u{1B}[31m\u{202E}name`) || !strings.Contains(text, "~/.cursor/mcp.json") {
		t.Fatalf("unsafe text output: %q", text)
	}
}
