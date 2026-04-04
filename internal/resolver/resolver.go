package resolver

import (
	"context"
	"net"
	"net/netip"
	"strings"
)

type Resolver interface {
	Lookup(ctx context.Context, ip netip.Addr) (string, error)
}

type ReverseDNS struct{}

func (ReverseDNS) Lookup(ctx context.Context, ip netip.Addr) (string, error) {
	names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return "", err
	}
	return strings.TrimSuffix(names[0], "."), nil
}
