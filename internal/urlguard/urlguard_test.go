package urlguard

import (
	"errors"
	"testing"
)

func TestAssertSafe_AllowedURLs(t *testing.T) {
	v := &Validator{ResolveHostnames: false}

	urls := []string{
		"https://mcp.example.com/api",
		"http://mcp.example.com/api",
		"https://93.184.216.34/mcp",
		"https://mcp.example.com:8443/api",
	}

	for _, u := range urls {
		t.Run(u, func(t *testing.T) {
			if err := v.AssertSafe(u); err != nil {
				t.Errorf("expected safe, got error: %v", err)
			}
		})
	}
}

func TestAssertSafe_BlockedSchemes(t *testing.T) {
	v := &Validator{ResolveHostnames: false}

	urls := []string{
		"ftp://mcp.example.com/api",
		"file:///etc/passwd",
		"gopher://evil.com",
		"javascript:alert(1)",
	}

	for _, u := range urls {
		t.Run(u, func(t *testing.T) {
			err := v.AssertSafe(u)
			if err == nil {
				t.Error("expected error for blocked scheme")
			}
			var unsafeErr *UnsafeURLError
			if !errors.As(err, &unsafeErr) {
				t.Errorf("expected UnsafeURLError, got %T", err)
			}
		})
	}
}

func TestAssertSafe_MalformedURLs(t *testing.T) {
	v := &Validator{ResolveHostnames: false}

	urls := []string{
		"",
		"not-a-url",
		"://missing-scheme",
	}

	for _, u := range urls {
		t.Run(u, func(t *testing.T) {
			err := v.AssertSafe(u)
			if err == nil {
				t.Error("expected error for malformed URL")
			}
		})
	}
}

func TestAssertSafe_BlockedLoopback(t *testing.T) {
	v := &Validator{ResolveHostnames: false}

	urls := []string{
		"http://localhost/mcp",
		"http://127.0.0.1/mcp",
		"http://127.0.0.2/mcp",
		"http://[::1]/mcp",
		"http://ip6-localhost/mcp",
	}

	for _, u := range urls {
		t.Run(u, func(t *testing.T) {
			err := v.AssertSafe(u)
			if err == nil {
				t.Errorf("expected loopback to be blocked: %s", u)
			}
		})
	}
}

func TestAssertSafe_BlockedPrivateRanges(t *testing.T) {
	v := &Validator{ResolveHostnames: false}

	urls := []string{
		"http://10.0.0.1/mcp",
		"http://10.255.255.255/mcp",
		"http://172.16.0.1/mcp",
		"http://172.31.255.255/mcp",
		"http://192.168.1.1/mcp",
		"http://192.168.0.100/mcp",
	}

	for _, u := range urls {
		t.Run(u, func(t *testing.T) {
			err := v.AssertSafe(u)
			if err == nil {
				t.Errorf("expected private IP to be blocked: %s", u)
			}
		})
	}
}

func TestAssertSafe_BlockedIMDS(t *testing.T) {
	v := &Validator{ResolveHostnames: false}

	urls := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://169.254.0.1/mcp",
	}

	for _, u := range urls {
		t.Run(u, func(t *testing.T) {
			err := v.AssertSafe(u)
			if err == nil {
				t.Errorf("expected IMDS/link-local IP to be blocked: %s", u)
			}
		})
	}
}

func TestAssertSafe_BlockedSpecialRanges(t *testing.T) {
	v := &Validator{ResolveHostnames: false}

	urls := []string{
		"http://0.0.0.0/mcp",
		"http://100.64.0.1/mcp",
		"http://192.0.0.1/mcp",
		"http://192.0.2.1/mcp",
		"http://198.51.100.1/mcp",
		"http://203.0.113.1/mcp",
		"http://240.0.0.1/mcp",
		"http://255.255.255.255/mcp",
	}

	for _, u := range urls {
		t.Run(u, func(t *testing.T) {
			err := v.AssertSafe(u)
			if err == nil {
				t.Errorf("expected special range to be blocked: %s", u)
			}
		})
	}
}

func TestAssertSafe_AllowPrivateNetworks(t *testing.T) {
	v := &Validator{AllowPrivateNetworks: true, ResolveHostnames: false}

	urls := []string{
		"http://localhost/mcp",
		"http://127.0.0.1/mcp",
		"http://10.0.0.1/mcp",
		"http://192.168.1.1/mcp",
		"http://169.254.169.254/mcp",
	}

	for _, u := range urls {
		t.Run(u, func(t *testing.T) {
			if err := v.AssertSafe(u); err != nil {
				t.Errorf("expected private to be allowed, got error: %v", err)
			}
		})
	}
}

func TestAssertSafe_DNSResolution(t *testing.T) {
	v := &Validator{ResolveHostnames: true}

	err := v.AssertSafe("http://this-domain-should-not-resolve-ever-12345.invalid/mcp")
	if err == nil {
		t.Error("expected DNS resolution failure to be blocked")
	}
}

func TestUnsafeURLError(t *testing.T) {
	err := &UnsafeURLError{Reason: "test reason"}
	if err.Error() != "test reason" {
		t.Errorf("error message = %q, want %q", err.Error(), "test reason")
	}
}
