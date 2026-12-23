package scanner

import (
	"crypto/md5"
	"fmt"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

type Finding struct {
	Tool        string   `json:"tool"`
	RuleID      string   `json:"rule_id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	Target      string   `json:"target"`
	Evidence    string   `json:"evidence,omitempty"`
	Fingerprint string   `json:"fingerprint"`
}

func NewFinding(ruleID, title string, severity Severity, category, description, remediation, target string, evidence ...string) Finding {
	ev := ""
	if len(evidence) > 0 {
		ev = evidence[0]
	}
	return Finding{
		Tool:        "mcp_scanner",
		RuleID:      ruleID,
		Title:       title,
		Severity:    severity,
		Category:    category,
		Description: description,
		Remediation: remediation,
		Target:      target,
		Evidence:    ev,
		Fingerprint: fingerprint(ruleID, target, title),
	}
}

func fingerprint(ruleID, target, title string) string {
	h := md5.Sum([]byte(ruleID + "|" + target + "|" + title))
	return fmt.Sprintf("%x", h)
}

type ToolInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Parameters  int    `json:"parameters"`
	RiskLevel   string `json:"risk_level"`
}

type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

type ScanResult struct {
	ServerURL      string         `json:"server_url"`
	Transport      string         `json:"transport"`
	ScanStatus     string         `json:"scan_status"`
	ToolsFound     int            `json:"tools_found"`
	Tools          []ToolInfo     `json:"tools"`
	Findings       []Finding      `json:"findings"`
	TotalFindings  int            `json:"total_findings"`
	SeverityCounts SeverityCounts `json:"severity_counts"`
	Score          *int           `json:"score"`
	Grade          string         `json:"grade"`
	ScanDurationMs int64          `json:"scan_duration_ms"`
	ScannedAt      string         `json:"scanned_at"`
}
