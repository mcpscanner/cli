package report

import (
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/mcpscanner/cli/internal/scanner"
)

type LocalTextReporter struct {
	Verbose bool
	Home    string
}

func (r *LocalTextReporter) ReportLocal(result *scanner.LocalScanResult, w io.Writer) error {
	clients := make(map[string]struct{})
	for _, server := range result.Servers {
		clients[server.Client] = struct{}{}
	}
	fmt.Fprintln(w, "  Local MCP Scan")
	if result.OverallGrade == "" {
		fmt.Fprintf(w, "  No MCP servers found · %d warnings\n\n", len(result.Warnings))
	} else {
		fmt.Fprintf(w, "  %d servers in %d clients · Overall: %s (worst server)\n", len(result.Servers), len(clients), result.OverallGrade)
		fmt.Fprintf(w, "  Grades: %s\n\n", gradeDistribution(result.GradeCounts))
	}
	lastClient := ""
	for _, server := range result.Servers {
		if server.Client != lastClient {
			fmt.Fprintf(w, "  %s\n", safeTerminal(server.Client))
			lastClient = server.Client
		}
		fmt.Fprintf(w, "    %s  %s", server.Grade, safeTerminal(server.Name))
		if server.Disabled {
			fmt.Fprint(w, " (disabled)")
		}
		if server.Package != nil {
			fmt.Fprintf(w, "     %s %s", safeTerminal(server.Package.Ecosystem), safeTerminal(server.Package.Name))
		} else if server.URL != "" {
			fmt.Fprintf(w, "     %s", safeTerminal(server.URL))
		} else if server.Command != "" {
			fmt.Fprintf(w, "     %s", safeTerminal(server.Command))
		}
		fmt.Fprintln(w)
		fmt.Fprintf(w, "       %s\n", safeTerminal(displayPath(server.Source, r.Home)))
		for _, finding := range server.Findings {
			fmt.Fprintf(w, "       %s %s\n", severityTag(string(finding.Severity)), safeTerminal(finding.Title))
			if r.Verbose || finding.Severity == scanner.SeverityHigh || finding.Severity == scanner.SeverityCritical {
				fmt.Fprintf(w, "         %s\n", safeTerminal(finding.Remediation))
			}
			if r.Verbose {
				fmt.Fprintf(w, "         %s\n", safeTerminal(finding.Description))
			}
		}
	}
	if len(result.Warnings) > 0 {
		fmt.Fprintln(w, "\n  Warnings")
		for _, warning := range result.Warnings {
			fmt.Fprintf(w, "    %s: %s\n", safeTerminal(displayPath(warning.Source, r.Home)), safeTerminal(warning.Message))
		}
	}
	return nil
}

func gradeDistribution(counts map[string]int) string {
	parts := make([]string, 0, len(counts))
	for _, grade := range []string{"F", "D", "C", "B", "A"} {
		if counts[grade] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[grade], grade))
		}
	}
	return strings.Join(parts, ", ")
}

func displayPath(value, home string) string {
	if home != "" {
		home = strings.TrimSuffix(strings.ReplaceAll(home, "\\", "/"), "/")
		value = strings.ReplaceAll(value, "\\", "/")
		if value == home {
			return "~"
		}
		if strings.HasPrefix(value, home+"/") {
			return "~" + strings.TrimPrefix(value, home)
		}
	}
	return value
}

func safeTerminal(value string) string {
	var output strings.Builder
	for _, char := range value {
		if unicode.IsControl(char) || char >= 0x202a && char <= 0x202e || char >= 0x2066 && char <= 0x2069 {
			fmt.Fprintf(&output, `\u{%X}`, char)
		} else {
			output.WriteRune(char)
		}
	}
	return output.String()
}
