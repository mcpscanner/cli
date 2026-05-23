package urlguard

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

type UnsafeURLError struct {
	Reason string
}

func (e *UnsafeURLError) Error() string {
	return e.Reason
}

type Validator struct {
	AllowPrivateNetworks bool
	ResolveHostnames     bool
}

func New() *Validator {
	return &Validator{
		ResolveHostnames: true,
	}
}

var allowedSchemes = map[string]bool{
	"http":  true,
	"https": true,
}

var blockedHostnames = map[string]bool{
	"localhost":      true,
	"ip6-localhost":  true,
	"ip6-loopback":  true,
	"broadcasthost":  true,
}

func (v *Validator) AssertSafe(rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return &UnsafeURLError{Reason: fmt.Sprintf("Malformed URL: %s", rawURL)}
	}

	scheme := strings.ToLower(parsed.Scheme)
	if !allowedSchemes[scheme] {
		return &UnsafeURLError{Reason: fmt.Sprintf("URL scheme '%s' not allowed; only http(s) permitted.", scheme)}
	}

	if v.AllowPrivateNetworks {
		return nil
	}

	host := strings.ToLower(parsed.Hostname())
	host = strings.Trim(host, "[]")

	if blockedHostnames[host] {
		return &UnsafeURLError{Reason: fmt.Sprintf("Hostname '%s' is a loopback alias.", host)}
	}

	if ip := net.ParseIP(host); ip != nil {
		return assertPublicIP(ip, "")
	}

	if !v.ResolveHostnames {
		return nil
	}

	ips, err := net.LookupHost(host)
	if err != nil || len(ips) == 0 {
		return &UnsafeURLError{Reason: fmt.Sprintf("Cannot resolve hostname: %s", host)}
	}

	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if err := assertPublicIP(ip, host); err != nil {
			return err
		}
	}

	return nil
}

func assertPublicIP(ip net.IP, hostname string) error {
	if isPrivateOrReserved(ip) {
		label := ip.String()
		if hostname != "" {
			label = fmt.Sprintf("%s (resolves to %s)", hostname, ip.String())
		}
		return &UnsafeURLError{Reason: fmt.Sprintf("IP address %s is in a private/reserved range.", label)}
	}
	return nil
}

func isPrivateOrReserved(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}

	if ip.IsUnspecified() {
		return true
	}

	if ip4 := ip.To4(); ip4 != nil {
		// 169.254.0.0/16 — link-local / IMDS
		if ip4[0] == 169 && ip4[1] == 254 {
			return true
		}
		// 100.64.0.0/10 — shared address space (CGN)
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		// 192.0.0.0/24 — IETF protocol assignments
		if ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 0 {
			return true
		}
		// 192.0.2.0/24 — TEST-NET-1
		if ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 2 {
			return true
		}
		// 198.51.100.0/24 — TEST-NET-2
		if ip4[0] == 198 && ip4[1] == 51 && ip4[2] == 100 {
			return true
		}
		// 203.0.113.0/24 — TEST-NET-3
		if ip4[0] == 203 && ip4[1] == 0 && ip4[2] == 113 {
			return true
		}
		// 240.0.0.0/4 — reserved for future use
		if ip4[0] >= 240 {
			return true
		}
		// 0.0.0.0/8
		if ip4[0] == 0 {
			return true
		}
	}

	return false
}
