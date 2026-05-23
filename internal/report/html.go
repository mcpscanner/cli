package report

import (
	"embed"
	"html/template"
	"io"
	"strings"

	"github.com/mcpscanner/cli/internal/scanner"
)

//go:embed templates/report.html.tmpl
var templateFS embed.FS

type HTMLReporter struct{}

func (r *HTMLReporter) Report(result *scanner.ScanResult, w io.Writer) error {
	funcMap := template.FuncMap{
		"upper": strings.ToUpper,
		"string": func(s scanner.Severity) string {
			return string(s)
		},
		"gradeClass": func(grade string) string {
			switch grade {
			case "A":
				return "grade-A"
			case "B":
				return "grade-B"
			case "C":
				return "grade-C"
			case "D":
				return "grade-D"
			case "F":
				return "grade-F"
			default:
				return "grade-NA"
			}
		},
		"derefInt": func(p *int) int {
			if p == nil {
				return 0
			}
			return *p
		},
		"securityFindings": func(findings []scanner.Finding) []scanner.Finding {
			return filterNonOperational(findings)
		},
		"operationalFindings": func(findings []scanner.Finding) []scanner.Finding {
			return filterOperational(findings)
		},
	}

	tmpl, err := template.New("report.html.tmpl").Funcs(funcMap).ParseFS(templateFS, "templates/report.html.tmpl")
	if err != nil {
		return err
	}

	return tmpl.Execute(w, result)
}
