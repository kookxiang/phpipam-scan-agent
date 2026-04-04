package planner

import (
	"net/netip"
	"reflect"
	"testing"

	"phpipam-scan-agent/internal/model"
)

func TestTargetsUpdateUsesExistingIPs(t *testing.T) {
	got, err := Targets(model.Job{
		Mode:        model.ModeUpdate,
		ExistingIPs: []string{"192.0.2.2", "192.0.2.1", "192.0.2.2"},
	})
	if err != nil {
		t.Fatalf("Targets() error = %v", err)
	}
	want := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Targets() = %v, want %v", got, want)
	}
}

func TestTargetsDiscoverExcludesExistingAndExcluded(t *testing.T) {
	got, err := Targets(model.Job{
		Mode:        model.ModeDiscover,
		CIDR:        "192.0.2.0/29",
		ExistingIPs: []string{"192.0.2.2"},
		ExcludedIPs: []string{"192.0.2.5"},
	})
	if err != nil {
		t.Fatalf("Targets() error = %v", err)
	}
	want := []netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("192.0.2.3"),
		netip.MustParseAddr("192.0.2.4"),
		netip.MustParseAddr("192.0.2.6"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Targets() = %v, want %v", got, want)
	}
}

func TestTargetsDiscover31And32(t *testing.T) {
	tests := []struct {
		cidr string
		want []netip.Addr
	}{
		{
			cidr: "192.0.2.10/31",
			want: []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")},
		},
		{
			cidr: "192.0.2.10/32",
			want: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		},
	}

	for _, tt := range tests {
		got, err := Targets(model.Job{Mode: model.ModeDiscover, CIDR: tt.cidr})
		if err != nil {
			t.Fatalf("%s: Targets() error = %v", tt.cidr, err)
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Fatalf("%s: Targets() = %v, want %v", tt.cidr, got, tt.want)
		}
	}
}
