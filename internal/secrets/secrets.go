package secrets

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	namedSecret  = regexp.MustCompile(`(?i)(password|secret|token|api[_-]?key|authorization)`)
	placeholder  = regexp.MustCompile(`(?i)^(?:your[-_].*|<[^>]+>|x+|\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[^%]+%)$`)
	knownFormats = []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"AWS access key", regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)},
		{"GitHub token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`)},
		{"GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`)},
		{"Slack token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
		{"OpenAI token", regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b`)},
		{"Anthropic token", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{16,}\b`)},
		{"Google API key", regexp.MustCompile(`\bAIza[A-Za-z0-9_-]{30,}\b`)},
		{"Stripe secret", regexp.MustCompile(`\b[sr]k_live_[A-Za-z0-9]{16,}\b`)},
		{"npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{30,}\b`)},
		{"private key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
	}
)

func Mask(string) string {
	return "****"
}

func Detect(name, value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || isReferenceOrPlaceholder(name, value) {
		return "", false
	}
	for _, format := range knownFormats {
		if format.re.MatchString(value) {
			return format.kind, true
		}
	}
	if namedSecret.MatchString(name) && len(value) >= 8 {
		return "credential", true
	}
	if kind, ok := credentialInURL(value); ok {
		return kind, true
	}
	return "", false
}

func isReferenceOrPlaceholder(name, value string) bool {
	if placeholder.MatchString(value) || strings.EqualFold(value, "true") || strings.EqualFold(value, "false") {
		return true
	}
	if regexp.MustCompile(`^\d+$`).MatchString(value) {
		return true
	}
	upperName := strings.ToUpper(name)
	return strings.HasSuffix(upperName, "PUBLIC_KEY") || strings.HasPrefix(value, "pk_live_")
}

func credentialInURL(value string) (string, bool) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	if u.User != nil {
		if _, set := u.User.Password(); set {
			return "password in connection URL", true
		}
	}
	for key, values := range u.Query() {
		for _, value := range values {
			if namedSecret.MatchString(key) && len(value) >= 8 && !placeholder.MatchString(value) {
				return "credential in URL query", true
			}
		}
	}
	return "", false
}
