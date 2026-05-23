package scanner

import "testing"

func TestCalculateScore(t *testing.T) {
	tests := []struct {
		name      string
		findings  []Finding
		wantScore int
		wantGrade string
	}{
		{
			name:      "no findings is perfect score",
			findings:  nil,
			wantScore: 100,
			wantGrade: "A",
		},
		{
			name: "one critical drops 40",
			findings: []Finding{
				{Severity: SeverityCritical},
			},
			wantScore: 60,
			wantGrade: "D",
		},
		{
			name: "one high drops 15",
			findings: []Finding{
				{Severity: SeverityHigh},
			},
			wantScore: 85,
			wantGrade: "B",
		},
		{
			name: "one medium drops 5",
			findings: []Finding{
				{Severity: SeverityMedium},
			},
			wantScore: 95,
			wantGrade: "A",
		},
		{
			name: "one low drops 1",
			findings: []Finding{
				{Severity: SeverityLow},
			},
			wantScore: 99,
			wantGrade: "A",
		},
		{
			name: "info does not affect score",
			findings: []Finding{
				{Severity: SeverityInfo},
			},
			wantScore: 100,
			wantGrade: "A",
		},
		{
			name: "score floors at zero",
			findings: []Finding{
				{Severity: SeverityCritical},
				{Severity: SeverityCritical},
				{Severity: SeverityCritical},
			},
			wantScore: 0,
			wantGrade: "F",
		},
		{
			name: "grade B boundary at 80",
			findings: []Finding{
				{Severity: SeverityHigh},
				{Severity: SeverityLow},
				{Severity: SeverityLow},
				{Severity: SeverityLow},
				{Severity: SeverityLow},
			},
			wantScore: 81,
			wantGrade: "B",
		},
		{
			name: "grade C boundary at 70",
			findings: []Finding{
				{Severity: SeverityHigh},
				{Severity: SeverityHigh},
			},
			wantScore: 70,
			wantGrade: "C",
		},
		{
			name: "grade D boundary at 50",
			findings: []Finding{
				{Severity: SeverityCritical},
				{Severity: SeverityMedium},
				{Severity: SeverityMedium},
			},
			wantScore: 50,
			wantGrade: "D",
		},
		{
			name: "mixed severities",
			findings: []Finding{
				{Severity: SeverityCritical},
				{Severity: SeverityHigh},
				{Severity: SeverityMedium},
				{Severity: SeverityLow},
				{Severity: SeverityInfo},
			},
			wantScore: 39,
			wantGrade: "F",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score, grade := CalculateScore(tt.findings)
			if score != tt.wantScore {
				t.Errorf("score = %d, want %d", score, tt.wantScore)
			}
			if grade != tt.wantGrade {
				t.Errorf("grade = %q, want %q", grade, tt.wantGrade)
			}
		})
	}
}

func TestCountBySeverity(t *testing.T) {
	findings := []Finding{
		{Severity: SeverityCritical},
		{Severity: SeverityCritical},
		{Severity: SeverityHigh},
		{Severity: SeverityMedium},
		{Severity: SeverityMedium},
		{Severity: SeverityMedium},
		{Severity: SeverityLow},
		{Severity: SeverityInfo},
		{Severity: SeverityInfo},
	}

	c := CountBySeverity(findings)

	if c.Critical != 2 {
		t.Errorf("critical = %d, want 2", c.Critical)
	}
	if c.High != 1 {
		t.Errorf("high = %d, want 1", c.High)
	}
	if c.Medium != 3 {
		t.Errorf("medium = %d, want 3", c.Medium)
	}
	if c.Low != 1 {
		t.Errorf("low = %d, want 1", c.Low)
	}
	if c.Info != 2 {
		t.Errorf("info = %d, want 2", c.Info)
	}
}
