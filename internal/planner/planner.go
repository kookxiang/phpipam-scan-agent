package planner

import (
	"fmt"
	"net/netip"
	"slices"

	"phpipam-scan-agent/internal/model"
)

func Targets(job model.Job) ([]netip.Addr, error) {
	switch job.Mode {
	case model.ModeUpdate:
		return parseAndUnique(job.ExistingIPs)
	case model.ModeDiscover:
		return discoverTargets(job)
	default:
		return nil, fmt.Errorf("unsupported job mode %q", job.Mode)
	}
}

func discoverTargets(job model.Job) ([]netip.Addr, error) {
	prefix, err := netip.ParsePrefix(job.CIDR)
	if err != nil {
		return nil, fmt.Errorf("parse cidr %q: %w", job.CIDR, err)
	}
	if !prefix.Addr().Is4() {
		return nil, fmt.Errorf("only IPv4 is supported for now: %q", job.CIDR)
	}

	existing, err := parseAndUnique(job.ExistingIPs)
	if err != nil {
		return nil, fmt.Errorf("parse existing_ips: %w", err)
	}
	excluded, err := parseAndUnique(job.ExcludedIPs)
	if err != nil {
		return nil, fmt.Errorf("parse excluded_ips: %w", err)
	}

	blocked := make(map[netip.Addr]struct{}, len(existing)+len(excluded))
	for _, ip := range existing {
		blocked[ip] = struct{}{}
	}
	for _, ip := range excluded {
		blocked[ip] = struct{}{}
	}

	all, err := hosts(prefix)
	if err != nil {
		return nil, err
	}

	out := make([]netip.Addr, 0, len(all))
	for _, ip := range all {
		if _, skip := blocked[ip]; skip {
			continue
		}
		out = append(out, ip)
	}
	return out, nil
}

func parseAndUnique(raw []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(raw))
	seen := make(map[netip.Addr]struct{}, len(raw))
	for _, item := range raw {
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("parse ip %q: %w", item, err)
		}
		if !addr.Is4() {
			return nil, fmt.Errorf("only IPv4 is supported for now: %q", item)
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int {
		return compareAddr(a, b)
	})
	return out, nil
}

func hosts(prefix netip.Prefix) ([]netip.Addr, error) {
	prefix = prefix.Masked()
	ones := prefix.Bits()
	start := prefix.Addr()

	switch ones {
	case 32:
		return []netip.Addr{start}, nil
	case 31:
		next := start.Next()
		if !next.IsValid() {
			return nil, fmt.Errorf("cidr %q overflows", prefix.String())
		}
		return []netip.Addr{start, next}, nil
	}

	broadcast, err := broadcastAddr(prefix)
	if err != nil {
		return nil, err
	}
	cur := start.Next()
	if !cur.IsValid() {
		return nil, fmt.Errorf("cidr %q has no usable hosts", prefix.String())
	}

	out := make([]netip.Addr, 0)
	for cur.IsValid() && cur != broadcast {
		out = append(out, cur)
		next := cur.Next()
		if !next.IsValid() {
			break
		}
		cur = next
	}
	return out, nil
}

func broadcastAddr(prefix netip.Prefix) (netip.Addr, error) {
	addr := prefix.Masked().Addr().As4()
	hostBits := 32 - prefix.Bits()
	ipv := uint32(addr[0])<<24 | uint32(addr[1])<<16 | uint32(addr[2])<<8 | uint32(addr[3])
	var mask uint32
	if hostBits == 32 {
		mask = ^uint32(0)
	} else {
		mask = (1 << hostBits) - 1
	}
	ipv |= mask
	return netip.AddrFrom4([4]byte{byte(ipv >> 24), byte(ipv >> 16), byte(ipv >> 8), byte(ipv)}), nil
}

func compareAddr(a, b netip.Addr) int {
	aa := a.As4()
	bb := b.As4()
	for i := range aa {
		if aa[i] < bb[i] {
			return -1
		}
		if aa[i] > bb[i] {
			return 1
		}
	}
	return 0
}
