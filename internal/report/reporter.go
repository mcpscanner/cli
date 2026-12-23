package report

import (
	"fmt"
	"io"

	"github.com/mcpscanner/cli/internal/scanner"
)

type Reporter interface {
	Report(result *scanner.ScanResult, w io.Writer) error
}

type ConfigReporter interface {
	ReportConfig(result *scanner.ConfigScanResult, w io.Writer) error
}

func ValidateFormat(format string, config bool) error {
	switch format {
	case "text", "json":
		return nil
	case "html":
		if !config {
			return nil
		}
		return fmt.Errorf("format %q is not supported for config scans; use text or json", format)
	default:
		return fmt.Errorf("unknown output format %q; use text, json, or html", format)
	}
}

func ValidateLocalFormat(format string) error {
	if format != "text" && format != "json" {
		return fmt.Errorf("format %q is not supported for local scans; use text or json", format)
	}
	return nil
}

func GetConfig(format string) ConfigReporter {
	switch format {
	case "json":
		return &JSONReporter{}
	default:
		return &TextReporter{}
	}
}

func Get(format string) Reporter {
	switch format {
	case "json":
		return &JSONReporter{}
	case "html":
		return &HTMLReporter{}
	default:
		return &TextReporter{}
	}
}
