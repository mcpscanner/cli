package secrets

import "testing"

func TestMaskNeverRevealsValue(t *testing.T) {
	for _, value := range []string{"short", "hunter2ab", "sk-1234567890abcdef"} {
		if got := Mask(value); got != "****" {
			t.Errorf("Mask(%q) = %q", value, got)
		}
	}
}

func TestDetect(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
		match bool
	}{
		{name: "github token", key: "GITHUB_TOKEN", value: "ghp_" + "abcdefghijklmnopqrstuvwxyz1234567890", match: true},
		{name: "named secret", key: "Authorization", value: "Bearer a-very-long-value", match: true},
		{name: "environment reference", key: "GITHUB_TOKEN", value: "${env:TOKEN}"},
		{name: "input reference", key: "PASSWORD", value: "${input:password}"},
		{name: "placeholder", key: "API_KEY", value: "your-api-key"},
		{name: "public key", key: "STRIPE_PUBLIC_KEY", value: "pk_live_abcdefghijkl"},
		{name: "short value", key: "TOKEN", value: "short"},
		{name: "ordinary value", key: "PORT", value: "8080"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, got := Detect(tt.key, tt.value)
			if got != tt.match {
				t.Errorf("Detect() match = %v, want %v", got, tt.match)
			}
		})
	}
}
