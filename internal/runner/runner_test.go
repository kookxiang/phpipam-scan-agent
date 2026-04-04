package runner

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"phpipam-scan-agent/internal/config"
	"phpipam-scan-agent/internal/model"
	"phpipam-scan-agent/internal/probe"
)

type fakeProber struct {
	results map[string]probe.Result
	errs    map[string]error
}

func (f fakeProber) Probe(_ context.Context, ip netip.Addr) (probe.Result, error) {
	if err := f.errs[ip.String()]; err != nil {
		return probe.Result{}, err
	}
	return f.results[ip.String()], nil
}

func (fakeProber) Close() error { return nil }

type fakeResolver struct {
	names map[string]string
	errs  map[string]error
}

func (f fakeResolver) Lookup(_ context.Context, ip netip.Addr) (string, error) {
	if err := f.errs[ip.String()]; err != nil {
		return "", err
	}
	return f.names[ip.String()], nil
}

func TestScanTargetsReverseDNSOptional(t *testing.T) {
	s := &Scanner{
		cfg: configForTest(),
		prober: fakeProber{
			results: map[string]probe.Result{
				"192.0.2.1": {IP: netip.MustParseAddr("192.0.2.1"), Alive: true, RTT: 12 * time.Millisecond},
				"192.0.2.2": {IP: netip.MustParseAddr("192.0.2.2"), Alive: false},
			},
		},
		resolver: fakeResolver{
			names: map[string]string{"192.0.2.1": "host1.example.com"},
		},
	}

	alive, err := s.scanTargets(context.Background(), "10", model.ModeUpdate, []netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("192.0.2.2"),
	}, true)
	if err != nil {
		t.Fatalf("scanTargets() error = %v", err)
	}
	if len(alive) != 1 {
		t.Fatalf("len(alive) = %d, want 1", len(alive))
	}
	if alive[0].Hostname != "host1.example.com" {
		t.Fatalf("Hostname = %q", alive[0].Hostname)
	}
}

func TestScanTargetsReverseDNSFailureDoesNotFailJob(t *testing.T) {
	s := &Scanner{
		cfg: configForTest(),
		prober: fakeProber{
			results: map[string]probe.Result{
				"192.0.2.1": {IP: netip.MustParseAddr("192.0.2.1"), Alive: true, RTT: 12 * time.Millisecond},
			},
		},
		resolver: fakeResolver{
			errs: map[string]error{"192.0.2.1": errors.New("dns failed")},
		},
	}

	alive, err := s.scanTargets(context.Background(), "10", model.ModeUpdate, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, true)
	if err != nil {
		t.Fatalf("scanTargets() error = %v", err)
	}
	if len(alive) != 1 || alive[0].Hostname != "" {
		t.Fatalf("alive = %+v, want host without hostname", alive)
	}
}

func TestScanTargetsProbeErrorDoesNotFailJob(t *testing.T) {
	s := &Scanner{
		cfg: configForTest(),
		prober: fakeProber{
			errs: map[string]error{"192.0.2.1": errors.New("permission denied")},
		},
		resolver: fakeResolver{},
	}

	alive, err := s.scanTargets(context.Background(), "10", model.ModeUpdate, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, false)
	if err != nil {
		t.Fatalf("scanTargets() error = %v", err)
	}
	if len(alive) != 0 {
		t.Fatalf("alive = %+v, want empty", alive)
	}
}

func TestSubnetCIDRSupportsDecimalSubnet(t *testing.T) {
	got, err := subnetCIDR("3232235776", "24")
	if err != nil {
		t.Fatalf("subnetCIDR() error = %v", err)
	}
	if got != "192.168.1.0/24" {
		t.Fatalf("subnetCIDR() = %q", got)
	}
}

func TestToJobBuildsExistingAndExcludedIPs(t *testing.T) {
	job, err := toJob(model.Subnet{
		ID:         "10",
		Subnet:     "192.0.2.0",
		Mask:       "29",
		ResolveDNS: true,
	}, []model.Address{
		{ID: "1", IP: "192.0.2.1"},
		{ID: "2", IP: "192.0.2.2", ExcludePing: true},
	}, model.ModeDiscover)
	if err != nil {
		t.Fatalf("toJob() error = %v", err)
	}
	if len(job.ExistingIPs) != 2 {
		t.Fatalf("ExistingIPs = %v", job.ExistingIPs)
	}
	if len(job.ExcludedIPs) != 1 || job.ExcludedIPs[0] != "192.0.2.2" {
		t.Fatalf("ExcludedIPs = %v", job.ExcludedIPs)
	}
	if job.ExistingAddressIDs["192.0.2.1"] != "1" {
		t.Fatalf("ExistingAddressIDs = %v", job.ExistingAddressIDs)
	}
}

func configForTest() config.Config {
	return config.Config{
		ServerURL:        "https://example.com",
		ScanAgentCode:    "abc",
		API:              config.APIConfig{AppID: "app", AppCode: "token"},
		Timeout:          time.Second,
		Concurrency:      4,
		EnableReverseDNS: true,
	}
}
