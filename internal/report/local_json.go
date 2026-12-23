package report

import (
	"encoding/json"
	"io"

	"github.com/mcpscanner/cli/internal/scanner"
)

func (r *JSONReporter) ReportLocal(result *scanner.LocalScanResult, w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
