package scanner

import (
	"fmt"
	"time"

	"github.com/mcpscanner/cli/internal/urlguard"
)

type ProgressFunc func(phase, detail string)

const (
	maxProbedTools       = 30
	defaultDeadline      = 22 * time.Second
	defaultRequestBudget = 800
)

type Scanner struct {
	Timeout       int
	Token         string
	URLGuard      *urlguard.Validator
	OnProgress    ProgressFunc
	Deadline      time.Duration
	RequestBudget int

	deadlineAt   time.Time
	requestCount int
}

func New() *Scanner {
	return &Scanner{
		Timeout:       60,
		URLGuard:      urlguard.New(),
		Deadline:      defaultDeadline,
		RequestBudget: defaultRequestBudget,
	}
}

func (s *Scanner) ScanHTTP(serverURL string) (*ScanResult, error) {
	if err := s.URLGuard.AssertSafe(serverURL); err != nil {
		return nil, err
	}

	start := time.Now()
	deadline := s.Deadline
	if deadline == 0 {
		deadline = defaultDeadline
	}
	s.deadlineAt = start.Add(deadline)
	s.requestCount = 0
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

		probeTools := tools
		if len(probeTools) > maxProbedTools {
			probeTools = probeTools[:maxProbedTools]
			opFindings = append(opFindings, NewFinding(
				"mcp/scan-tools-probe-capped", "Active probing capped for large tool list", SeverityInfo, "operational",
				fmt.Sprintf("All %d tools were statically analysed, but live injection probing was limited to the first %d to bound scan time and request volume.", len(tools), maxProbedTools),
				"No action required — scan coverage note.", serverURL))
		}

		for _, tool := range probeTools {
			if s.outOfTime() {
				opFindings = appendOpOnce(opFindings, NewFinding(
					"mcp/scan-deadline-reached", "Scan deadline reached — probing stopped early", SeverityInfo, "operational",
					"The overall scan time budget was reached; remaining tools were not actively probed. Findings may be incomplete.",
					"No action required — scan coverage note.", serverURL))
				break
			}
			if s.budgetExceeded() {
				opFindings = appendOpOnce(opFindings, NewFinding(
					"mcp/scan-probe-budget-reached", "Subrequest budget reached — probing stopped early", SeverityInfo, "operational",
					"The scanner hit its outbound-request safety limit; remaining tools were not actively probed. Findings may be incomplete.",
					"No action required — scan coverage note.", serverURL))
				break
			}
			allFindings = append(allFindings, s.testToolSecurity(serverURL, tool)...)
		}

		if s.outOfTime() || s.budgetExceeded() {
			opFindings = appendOpOnce(opFindings, NewFinding(
				"mcp/scan-rate-limit-skipped", "Rate-limit check skipped — scan budget reached", SeverityInfo, "operational",
				"The rate-limiting probe was skipped because the scan hit its time or request budget.",
				"No action required — scan coverage note.", serverURL))
		} else {
			rlFindings, rlOp := s.testRateLimit(serverURL, tools)
			allFindings = append(allFindings, rlFindings...)
			opFindings = append(opFindings, rlOp...)
		}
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

func (s *Scanner) outOfTime() bool {
	return !s.deadlineAt.IsZero() && time.Now().After(s.deadlineAt)
}

func (s *Scanner) budgetExceeded() bool {
	return s.RequestBudget > 0 && s.requestCount >= s.RequestBudget
}

func appendOpOnce(findings []Finding, finding Finding) []Finding {
	if hasRuleID(findings, finding.RuleID) {
		return findings
	}
	return append(findings, finding)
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
