package resolver

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type stubResolver struct {
	name string
	err  error
}

func (s stubResolver) Lookup(_ context.Context, _ netip.Addr) (string, error) {
	return s.name, s.err
}

func TestChainPrefersFirstSuccessfulResolver(t *testing.T) {
	chain := NewChain(
		stubResolver{name: "ptr.example.com"},
		stubResolver{name: "lease-host"},
	)

	name, err := chain.Lookup(context.Background(), netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if name != "ptr.example.com" {
		t.Fatalf("name = %q", name)
	}
}

func TestChainFallsBackWhenFirstResolverHasNoResult(t *testing.T) {
	chain := NewChain(
		stubResolver{err: errors.New("nxdomain")},
		stubResolver{name: "lease-host"},
	)

	name, err := chain.Lookup(context.Background(), netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if name != "lease-host" {
		t.Fatalf("name = %q", name)
	}
}

func TestNewDHCPDLeasesParsesActiveHostnames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dhcpd.leases")
	content := `
lease 192.0.2.10 {
  starts 6 2026/04/04 16:00:00;
  ends 6 2026/04/04 17:00:00;
  binding state active;
  next binding state free;
  client-hostname "host-a";
}
lease 192.0.2.20 {
  starts 6 2026/04/04 16:00:00;
  ends 6 2026/04/04 17:00:00;
  binding state free;
  client-hostname "host-b";
}
lease 192.0.2.30 {
  starts 6 2026/04/04 16:00:00;
  ends 6 2026/04/04 17:00:00;
  next binding state active;
  hostname "host-c";
}
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	leases, err := NewDHCPDLeases(path)
	if err != nil {
		t.Fatalf("NewDHCPDLeases() error = %v", err)
	}

	name, err := leases.Lookup(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if name != "host-a" {
		t.Fatalf("name = %q", name)
	}

	name, err = leases.Lookup(context.Background(), netip.MustParseAddr("192.0.2.20"))
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if name != "" {
		t.Fatalf("name = %q, want empty", name)
	}

	name, err = leases.Lookup(context.Background(), netip.MustParseAddr("192.0.2.30"))
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if name != "host-c" {
		t.Fatalf("name = %q", name)
	}
}

func TestDHCPDLeasesReloadsWhenFileChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dhcpd.leases")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
	}

	write(`
lease 192.0.2.10 {
  binding state active;
  client-hostname "host-a";
}
`)

	leases, err := NewDHCPDLeases(path)
	if err != nil {
		t.Fatalf("NewDHCPDLeases() error = %v", err)
	}

	name, err := leases.Lookup(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if name != "host-a" {
		t.Fatalf("name = %q", name)
	}

	time.Sleep(1100 * time.Millisecond)
	write(`
lease 192.0.2.10 {
  binding state active;
  client-hostname "host-b";
}
`)

	name, err = leases.Lookup(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if name != "host-b" {
		t.Fatalf("name = %q", name)
	}
}
