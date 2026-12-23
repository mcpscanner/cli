package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/mcpscanner/cli/internal/scanner"
)

type TextReporter struct{}

const banner = `
 __  __  ____ ____    ____
|  \/  |/ ___|  _ \  / ___|  ___ __ _ _ __  _ __   ___ _ __
| |\/| | |   | |_) | \___ \ / __/ _` + "`" + ` | '_ \| '_ \ / _ \ '__|
| |  | | |___|  __/   ___) | (_| (_| | | | | | | |  __/ |
|_|  |_|\____|_|     |____/ \___\__,_|_| |_|_| |_|\___|_|
`

func (r *TextReporter) Report(result *scanner.ScanResult, w io.Writer) error {
	line := strings.Repeat("─", 60)

	fmt.Fprint(w, banner)
	fmt.Fprintf(w, "%s\n", line)
	fmt.Fprintf(w, "  Security Scan Report\n")
	fmt.Fprintf(w, "%s\n\n", line)

	fmt.Fprintf(w, "  Server:   %s\n", result.ServerURL)
	fmt.Fprintf(w, "  Status:   %s\n", result.ScanStatus)
	fmt.Fprintf(w, "  Tools:    %d found\n", result.ToolsFound)
	fmt.Fprintf(w, "  Duration: %dms\n", result.ScanDurationMs)
	fmt.Fprintf(w, "  Time:     %s\n", result.ScannedAt)

	fmt.Fprintf(w, "\n%s\n", line)

	if result.Score != nil {
		fmt.Fprintf(w, "  Score: %d/100  Grade: %s\n", *result.Score, result.Grade)
	} else {
		fmt.Fprintf(w, "  Score: N/A    Grade: N/A\n")
	}

	fmt.Fprintf(w, "\n  Severity Breakdown:\n")
	fmt.Fprintf(w, "    Critical: %d\n", result.SeverityCounts.Critical)
	fmt.Fprintf(w, "    High:     %d\n", result.SeverityCounts.High)
	fmt.Fprintf(w, "    Medium:   %d\n", result.SeverityCounts.Medium)
	fmt.Fprintf(w, "    Low:      %d\n", result.SeverityCounts.Low)
	fmt.Fprintf(w, "    Info:     %d\n", result.SeverityCounts.Info)

	fmt.Fprintf(w, "\n%s\n", line)

	if len(result.Tools) > 0 {
		fmt.Fprintf(w, "  Tools Discovered:\n\n")
		for _, t := range result.Tools {
			risk := severityTag(t.RiskLevel)
			fmt.Fprintf(w, "    %s %s\n", risk, t.Name)
			if t.Description != "" {
				fmt.Fprintf(w, "      %s\n", t.Description)
			}
		}
		fmt.Fprintf(w, "\n%s\n", line)
	}

	secFindings := filterNonOperational(result.Findings)
	opFindings := filterOperational(result.Findings)

	if len(secFindings) > 0 {
		fmt.Fprintf(w, "  Security Findings (%d):\n\n", len(secFindings))
		for i, f := range secFindings {
			tag := severityTag(string(f.Severity))
			fmt.Fprintf(w, "  %d. %s %s\n", i+1, tag, f.Title)
			fmt.Fprintf(w, "     Rule: %s\n", f.RuleID)
			fmt.Fprintf(w, "     %s\n", f.Description)
			fmt.Fprintf(w, "     Remediation: %s\n", f.Remediation)
			if f.Evidence != "" {
				fmt.Fprintf(w, "     Evidence: %s\n", f.Evidence)
			}
			fmt.Fprintln(w)
		}
	} else {
		fmt.Fprintf(w, "  No security findings.\n\n")
	}

	if len(opFindings) > 0 {
		fmt.Fprintf(w, "%s\n", line)
		fmt.Fprintf(w, "  Operational Notes (%d):\n\n", len(opFindings))
		for i, f := range opFindings {
			fmt.Fprintf(w, "  %d. [INFO] %s\n", i+1, f.Title)
			fmt.Fprintf(w, "     %s\n\n", f.Description)
		}
	}

	fmt.Fprintf(w, "%s\n", line)
	fmt.Fprintf(w, "  Scan by MCP Scanner — https://mcpscanner.dev\n")
	fmt.Fprintf(w, "  codelake Technologies LLC (an Akyros Labs brand)\n")
	fmt.Fprintf(w, "%s\n\n", line)

	return nil
}

func severityTag(sev string) string {
	switch sev {
	case "critical":
		return "[CRITICAL]"
	case "high":
		return "[HIGH]    "
	case "medium":
		return "[MEDIUM]  "
	case "low":
		return "[LOW]     "
	case "info":
		return "[INFO]    "
	default:
		return "[" + strings.ToUpper(sev) + "]"
	}
}

func (r *TextReporter) ReportConfig(result *scanner.ConfigScanResult, w io.Writer) error {
	line := strings.Repeat("─", 60)

	fmt.Fprint(w, banner)
	fmt.Fprintf(w, "%s\n", line)
	fmt.Fprintf(w, "  Config Security Scan Report\n")
	fmt.Fprintf(w, "%s\n\n", line)

	fmt.Fprintf(w, "  Servers:  %d analyzed\n", len(result.Servers))

	fmt.Fprintf(w, "\n%s\n", line)

	fmt.Fprintf(w, "  Score: %d/100  Grade: %s\n", result.Score, result.Grade)
	fmt.Fprintf(w, "\n  Severity Breakdown:\n")
	fmt.Fprintf(w, "    Critical: %d\n", result.SeverityCounts.Critical)
	fmt.Fprintf(w, "    High:     %d\n", result.SeverityCounts.High)
	fmt.Fprintf(w, "    Medium:   %d\n", result.SeverityCounts.Medium)
	fmt.Fprintf(w, "    Low:      %d\n", result.SeverityCounts.Low)
	fmt.Fprintf(w, "    Info:     %d\n", result.SeverityCounts.Info)

	fmt.Fprintf(w, "\n%s\n", line)

	names := make([]string, 0, len(result.Servers))
	for name := range result.Servers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		srv := result.Servers[name]
		fmt.Fprintf(w, "  Server: %s\n", name)
		fmt.Fprintf(w, "  Command: %s\n\n", srv.Command)

		if len(srv.Findings) == 0 {
			fmt.Fprintf(w, "    No findings.\n\n")
		} else {
			for i, f := range srv.Findings {
				tag := severityTag(string(f.Severity))
				fmt.Fprintf(w, "    %d. %s %s\n", i+1, tag, f.Title)
				fmt.Fprintf(w, "       %s\n", f.Description)
				fmt.Fprintf(w, "       Remediation: %s\n\n", f.Remediation)
			}
		}
		fmt.Fprintf(w, "%s\n", line)
	}

	fmt.Fprintf(w, "  Scan by MCP Scanner — https://mcpscanner.dev\n")
	fmt.Fprintf(w, "  codelake Technologies LLC (an Akyros Labs brand)\n")
	fmt.Fprintf(w, "%s\n\n", line)

	return nil
}

func filterNonOperational(findings []scanner.Finding) []scanner.Finding {
	var out []scanner.Finding
	for _, f := range findings {
		if f.Category != "operational" {
			out = append(out, f)
		}
	}
	return out
}

func filterOperational(findings []scanner.Finding) []scanner.Finding {
	var out []scanner.Finding
	for _, f := range findings {
		if f.Category == "operational" {
			out = append(out, f)
		}
	}
	return out
}
