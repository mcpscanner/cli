package scanner

func CalculateScore(findings []Finding) (score int, grade string) {
	penalty := 0
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			penalty += 40
		case SeverityHigh:
			penalty += 15
		case SeverityMedium:
			penalty += 5
		case SeverityLow:
			penalty += 1
		}
	}

	score = 100 - penalty
	if score < 0 {
		score = 0
	}

	switch {
	case score >= 90:
		grade = "A"
	case score >= 80:
		grade = "B"
	case score >= 70:
		grade = "C"
	case score >= 50:
		grade = "D"
	default:
		grade = "F"
	}
	return score, grade
}

func CountBySeverity(findings []Finding) SeverityCounts {
	var c SeverityCounts
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			c.Critical++
		case SeverityHigh:
			c.High++
		case SeverityMedium:
			c.Medium++
		case SeverityLow:
			c.Low++
		case SeverityInfo:
			c.Info++
		}
	}
	return c
}
