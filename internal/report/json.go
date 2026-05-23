package report

import (
	"encoding/json"
	"io"

	"github.com/mcpscanner/cli/internal/scanner"
)

type JSONReporter struct{}

func (r *JSONReporter) Report(result *scanner.ScanResult, w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

func (r *JSONReporter) ReportConfig(result *scanner.ConfigScanResult, w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
