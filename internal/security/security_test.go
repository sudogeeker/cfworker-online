package security

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/sudogeeker/cfworker-online/internal/config"
)

func TestIsDeniedIP(t *testing.T) {
	denied := []string{
		"0.0.0.0",
		"0.1.2.3",
		"10.0.0.1",
		"10.255.255.254",
		"100.64.0.1",
		"100.127.255.254",
		"127.0.0.1",
		"127.255.255.254",
		"169.254.169.254", // AWS/GCP/Azure metadata
		"172.16.0.1",
		"172.31.255.254",
		"192.0.0.1",
		"192.168.1.1",
		"198.18.0.1",
		"198.19.255.254",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"fe80::1%eth0",
		"ff02::1",
	}
	for _, s := range denied {
		addr := netip.MustParseAddr(s)
		if !IsDeniedIP(addr) {
			t.Errorf("expected IP %s to be DENIED", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"128.84.21.199",
		"172.15.255.254",
		"172.32.0.1",
		"100.63.255.254",
		"100.128.0.1",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
		"::ffff:93.184.216.34",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if IsDeniedIP(addr) {
			t.Errorf("expected public IP %s to be ALLOWED", s)
		}
	}
}

func TestValidatePublicIPsRejectsMixedSet(t *testing.T) {
	err := ValidatePublicIPs([]netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("127.0.0.1"),
	})
	if !errors.Is(err, ErrSSRFBlockedIP) {
		t.Fatalf("expected ErrSSRFBlockedIP when any resolved IP is private, got %v", err)
	}
	if err := ValidatePublicIPs(nil); !errors.Is(err, ErrSSRFBlockedIP) {
		t.Fatalf("expected ErrSSRFBlockedIP for empty IP set, got %v", err)
	}
}

func TestPolicyValidateURL(t *testing.T) {
	p := NewPolicy(config.SecurityConfig{
		RequireHTTPS: true,
		AllowedPorts: []int{443},
		AllowedHosts: []string{
			"ieeexplore.ieee.org",
			"*.sciencedirectassets.com",
		},
		PathPinnedHosts: []config.PathPinnedHost{
			{
				Host:         "raw.githubusercontent.com",
				PathPrefixes: []string{"/mlresearch/v*/", "/allowed-repo/"},
			},
		},
	})

	okURLs := []string{
		"https://ieeexplore.ieee.org/document/10456789",
		"https://IEEEXPLORE.IEEE.ORG./stamp/stamp.jsp?tp=&arnumber=123",
		"https://pdf.sciencedirectassets.com/file.pdf",
		"https://a.b.sciencedirectassets.com/file.pdf",
		"https://raw.githubusercontent.com/mlresearch/v202/main/paper.pdf",
		"https://raw.githubusercontent.com/allowed-repo/sub/doc.pdf",
	}
	for _, u := range okURLs {
		if _, err := p.ValidateURL(u); err != nil {
			t.Errorf("expected URL %s to be allowed, got error: %v", u, err)
		}
	}

	deniedCases := []struct {
		url  string
		want error
	}{
		{"http://ieeexplore.ieee.org/document/1", ErrHTTPSRequired},
		{"https://user:pass@ieeexplore.ieee.org/document/1", ErrHTTPSRequired},
		{"https://ieeexplore.ieee.org:8443/document/1", ErrHostNotAllowed},
		{"https://sciencedirectassets.com/file.pdf", ErrHostNotAllowed},     // apex should not match *.
		{"https://evilsciencedirectassets.com/file.pdf", ErrHostNotAllowed}, // suffix attack
		{"https://evil.example.com/file.pdf", ErrHostNotAllowed},
		{"https://raw.githubusercontent.com/other-org/secret.txt", ErrPathNotAllowed},
		{"https://raw.githubusercontent.com/mlresearch/v202/../../other/secret", ErrPathNotAllowed}, // traversal blocked
		{"https://raw.githubusercontent.com/mlresearch/other/paper.pdf", ErrPathNotAllowed},
	}

	for _, tc := range deniedCases {
		_, err := p.ValidateURL(tc.url)
		if !errors.Is(err, tc.want) {
			t.Errorf("URL %s: expected error %v, got %v", tc.url, tc.want, err)
		}
	}
}
