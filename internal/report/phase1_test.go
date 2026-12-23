package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/mcpscanner/cli/internal/scanner"
)

func TestValidateFormat(t *testing.T) {
	for _, format := range []string{"text", "json", "html"} {
		if err := ValidateFormat(format, false); err != nil {
			t.Errorf("HTTP format %q rejected: %v", format, err)
		}
	}
	for _, format := range []string{"text", "json"} {
		if err := ValidateFormat(format, true); err != nil {
			t.Errorf("config format %q rejected: %v", format, err)
		}
	}
	if err := ValidateFormat("html", true); err == nil {
		t.Error("config HTML must be rejected")
	}
	if err := ValidateFormat("yaml", false); err == nil {
		t.Error("unknown format must be rejected")
	}
}

func TestConfigTextSortsServers(t *testing.T) {
	result := testConfigResult()
	result.Servers["alpha"] = scanner.ConfigServerResult{Command: "node"}
	result.Servers["middle"] = scanner.ConfigServerResult{Command: "node"}
	var out bytes.Buffer
	if err := (&TextReporter{}).ReportConfig(result, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	alpha := strings.Index(text, "Server: alpha")
	middle := strings.Index(text, "Server: middle")
	shell := strings.Index(text, "Server: shell")
	if alpha < 0 || middle < 0 || shell < 0 || !(alpha < middle && middle < shell) {
		t.Errorf("servers not sorted: alpha=%d middle=%d shell=%d", alpha, middle, shell)
	}
}
