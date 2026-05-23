package report

import (
	"io"

	"github.com/mcpscanner/cli/internal/scanner"
)

type Reporter interface {
	Report(result *scanner.ScanResult, w io.Writer) error
}

type ConfigReporter interface {
	ReportConfig(result *scanner.ConfigScanResult, w io.Writer) error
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
