package egress

import (
	"errors"
	"testing"
)

func TestListInterfaces(t *testing.T) {
	ifaces, err := ListInterfaces()
	if err != nil {
		t.Fatalf("ListInterfaces failed: %v", err)
	}
	if len(ifaces) == 0 {
		t.Fatal("expected at least one OS network interface")
	}
}

func TestBinderDefaultAndValidation(t *testing.T) {
	b, err := NewBinder(BinderConfig{
		IPFamily:   "ipv4",
		StrictBind: false,
	}, nil, nil)
	if err != nil {
		t.Fatalf("default binder failed: %v", err)
	}
	if b.Label() != "default" {
		t.Fatalf("expected label default, got %q", b.Label())
	}

	if _, err := NewBinder(BinderConfig{
		IPFamily:   "ipv4",
		StrictBind: true,
	}, nil, nil); !errors.Is(err, ErrBindFailed) {
		t.Fatalf("expected ErrBindFailed when strict_bind=true with no iface/source_ip, got %v", err)
	}

	if _, err := NewBinder(BinderConfig{
		Interface:  "nonexistent-nic-cfwo-9999",
		IPFamily:   "ipv4",
		StrictBind: true,
	}, nil, nil); !errors.Is(err, ErrBindFailed) {
		t.Fatalf("expected ErrBindFailed for missing interface, got %v", err)
	}

	sb, err := NewBinder(BinderConfig{
		SourceIP:   "127.0.0.1",
		IPFamily:   "ipv4",
		StrictBind: true,
	}, nil, nil)
	if err != nil {
		t.Fatalf("source_ip binder failed: %v", err)
	}
	if sb.ActiveIP() != "127.0.0.1" {
		t.Fatalf("expected active IP 127.0.0.1, got %q", sb.ActiveIP())
	}
}

func TestSelectDialNetwork(t *testing.T) {
	if got := selectDialNetwork("tcp", "dual", true, false, true, true); got != "tcp4" {
		t.Fatalf("expected tcp4, got %s", got)
	}
	if got := selectDialNetwork("tcp", "dual", false, true, true, true); got != "tcp6" {
		t.Fatalf("expected tcp6, got %s", got)
	}
	if got := selectDialNetwork("udp", "ipv4", false, false, true, false); got != "udp4" {
		t.Fatalf("expected udp4, got %s", got)
	}
}
