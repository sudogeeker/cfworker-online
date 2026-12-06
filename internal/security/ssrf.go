package security

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrSSRFBlockedIP indicates a resolved or literal IP fell into a denied range.
var ErrSSRFBlockedIP = errors.New("target IP address is in a denied private or reserved range")

var (
	deniedIPv4Prefixes = mustParsePrefixes([]string{
		"0.0.0.0/8",      // "This" network (RFC 1122)
		"10.0.0.0/8",     // Private-Use (RFC 1918)
		"100.64.0.0/10",  // Shared Address Space / CGNAT (RFC 6598)
		"127.0.0.0/8",    // Loopback (RFC 1122)
		"169.254.0.0/16", // Link-Local / Cloud Metadata (RFC 3927)
		"172.16.0.0/12",  // Private-Use (RFC 1918)
		"192.0.0.0/24",   // IETF Protocol Assignments (RFC 6890)
		"192.168.0.0/16", // Private-Use (RFC 1918)
		"198.18.0.0/15",  // Benchmarking (RFC 2544)
		"224.0.0.0/4",    // Multicast (RFC 5771)
		"240.0.0.0/4",    // Reserved & Broadcast 255.255.255.255 (RFC 1112)
	})

	deniedIPv6Prefixes = mustParsePrefixes([]string{
		"::/128",    // Unspecified
		"::1/128",   // Loopback
		"fc00::/7",  // Unique Local Address (ULA)
		"fe80::/10", // Link-Local
		"ff00::/8",  // Multicast
	})
)

func mustParsePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			panic(fmt.Sprintf("invalid built-in SSRF CIDR %q: %v", s, err))
		}
		out = append(out, p)
	}
	return out
}

// IsDeniedIP reports whether addr belongs to any private, loopback, link-local,
// cloud metadata, CGNAT, multicast, or reserved CIDR range per SPEC Section 2.4.
func IsDeniedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	// Strip zone identifiers before prefix matching; zone-scoped addresses are
	// always link-local and must never be dialed.
	if addr.Zone() != "" {
		return true
	}
	// IPv4-mapped IPv6 addresses (::ffff:0:0/96) are checked against the IPv4 list.
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.Is4() {
		for _, p := range deniedIPv4Prefixes {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, p := range deniedIPv6Prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IPValidator validates resolved IP addresses before dialing.
type IPValidator func(addrs []netip.Addr) error

// ValidatePublicIPs enforces fail-closed SSRF checking: it returns
// ErrSSRFBlockedIP if addrs is empty or if ANY address in addrs is denied.
func ValidatePublicIPs(addrs []netip.Addr) error {
	if len(addrs) == 0 {
		return fmt.Errorf("%w: no IP addresses resolved", ErrSSRFBlockedIP)
	}
	for _, addr := range addrs {
		if IsDeniedIP(addr) {
			return fmt.Errorf("%w: %s", ErrSSRFBlockedIP, addr.String())
		}
	}
	return nil
}
