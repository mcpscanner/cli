package scanner

import (
	"time"

	"github.com/mcpscanner/cli/internal/urlguard"
)

type ProgressFunc func(phase, detail string)

type Scanner struct {
	Timeout      int
	Token        string
	URLGuard     *urlguard.Validator
	OnProgress   ProgressFunc
}

func New() *Scanner {
	return &Scanner{
		Timeout:  60,
		URLGuard: urlguard.New(),
	}
}

func (s *Scanner) ScanHTTP(serverURL string) (*ScanResult, error) {
	if err := s.URLGuard.AssertSafe(serverURL); err != nil {
		return nil, err
	}

	start := time.Now()
	var allFindings []Finding
	var opFindings []Finding

	tools, enumOp := s.enumerateTools(serverURL)
	opFindings = append(opFindings, enumOp...)

	unreachable := hasRuleID(enumOp, "mcp/scan-unreachable")

	if !unreachable {
		allFindings = append(allFindings, s.analyzeToolDefinitions(tools, serverURL)...)

		authFindings, authOp := s.testAuth(serverURL)
		allFindings = append(allFindings, authFindings...)
		opFindings = append(opFindings, authOp...)

		transportFindings, transportOp := s.testTransport(serverURL)
		allFindings = append(allFindings, transportFindings...)
		opFindings = append(opFindings, transportOp...)

		for _, tool := range tools {
			allFindings = append(allFindings, s.testToolSecurity(serverURL, tool)...)
		}

		rlFindings, rlOp := s.testRateLimit(serverURL, tools)
		allFindings = append(allFindings, rlFindings...)
		opFindings = append(opFindings, rlOp...)
	}

	allFindings = append(allFindings, opFindings...)

	scanStatus := determineScanStatus(unreachable, opFindings)

	var score *int
	grade := "N/A"
	if scanStatus != "failed" {
		s, g := CalculateScore(allFindings)
		score = &s
		grade = g
	}

	duration := time.Since(start).Milliseconds()

	toolInfos := make([]ToolInfo, len(tools))
	for i, t := range tools {
		toolInfos[i] = ToolInfo{
			Name:        t.Name,
			Description: t.Description,
			Parameters:  len(t.InputSchema.Properties),
			RiskLevel:   AssessToolRisk(t),
		}
	}

	return &ScanResult{
		ServerURL:      serverURL,
		Transport:      "http",
		ScanStatus:     scanStatus,
		ToolsFound:     len(tools),
		Tools:          toolInfos,
		Findings:       allFindings,
		TotalFindings:  len(allFindings),
		SeverityCounts: CountBySeverity(allFindings),
		Score:          score,
		Grade:          grade,
		ScanDurationMs: duration,
		ScannedAt:      time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func determineScanStatus(unreachable bool, opFindings []Finding) string {
	if unreachable {
		return "failed"
	}
	if len(opFindings) > 0 {
		return "partial"
	}
	return "complete"
}

func hasRuleID(findings []Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func (s *Scanner) progress(phase, detail string) {
	if s.OnProgress != nil {
		s.OnProgress(phase, detail)
	}
}

func secondsToDuration(sec int) time.Duration {
	return time.Duration(sec) * time.Second
}
