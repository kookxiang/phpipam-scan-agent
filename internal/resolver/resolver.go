package resolver

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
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

type Chain struct {
	resolvers []Resolver
}

func NewChain(resolvers ...Resolver) Chain {
	filtered := make([]Resolver, 0, len(resolvers))
	for _, r := range resolvers {
		if r != nil {
			filtered = append(filtered, r)
		}
	}
	return Chain{resolvers: filtered}
}

func (c Chain) Lookup(ctx context.Context, ip netip.Addr) (string, error) {
	var lastErr error
	for _, resolver := range c.resolvers {
		name, err := resolver.Lookup(ctx, ip)
		if err == nil && name != "" {
			return name, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	return "", lastErr
}

type DHCPDLeases struct {
	path  string
	mu    sync.RWMutex
	mtime time.Time
	hosts map[string]string
}

func NewDHCPDLeases(path string) (*DHCPDLeases, error) {
	hosts, mtime, err := loadDHCPDLeases(path)
	if err != nil {
		return nil, err
	}
	return &DHCPDLeases{
		path:  path,
		mtime: mtime,
		hosts: hosts,
	}, nil
}

func (d *DHCPDLeases) Lookup(_ context.Context, ip netip.Addr) (string, error) {
	if d == nil {
		return "", nil
	}
	if err := d.reloadIfNeeded(); err != nil {
		return "", err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.hosts[ip.String()], nil
}

var (
	leaseHeaderRE     = regexp.MustCompile(`^lease\s+([0-9.]+)\s+\{$`)
	clientHostnameRE  = regexp.MustCompile(`^client-hostname\s+"([^"]+)"\s*;$`)
	hostnameRE        = regexp.MustCompile(`^hostname\s+"([^"]+)"\s*;$`)
	bindingStateRE    = regexp.MustCompile(`^binding state\s+([^;]+)\s*;$`)
	nextBindingRE     = regexp.MustCompile(`^next binding state\s+([^;]+)\s*;$`)
	leaseBlockEndLine = "}"
)

func parseDHCPDLeases(r io.Reader) (map[string]string, error) {
	scanner := bufio.NewScanner(r)
	hosts := make(map[string]string)

	var inLease bool
	var leaseIP string
	var hostname string
	var bindingState string
	var nextBindingState string

	commit := func() {
		if leaseIP == "" || hostname == "" {
			return
		}
		if isActiveLease(bindingState, nextBindingState) {
			hosts[leaseIP] = hostname
		}
	}

	reset := func() {
		inLease = false
		leaseIP = ""
		hostname = ""
		bindingState = ""
		nextBindingState = ""
	}

	for lineNo := 1; scanner.Scan(); lineNo++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if !inLease {
			m := leaseHeaderRE.FindStringSubmatch(line)
			if len(m) == 2 {
				inLease = true
				leaseIP = m[1]
			}
			continue
		}

		if line == leaseBlockEndLine {
			commit()
			reset()
			continue
		}
		if m := clientHostnameRE.FindStringSubmatch(line); len(m) == 2 {
			hostname = m[1]
			continue
		}
		if m := hostnameRE.FindStringSubmatch(line); len(m) == 2 && hostname == "" {
			hostname = m[1]
			continue
		}
		if m := bindingStateRE.FindStringSubmatch(line); len(m) == 2 {
			bindingState = strings.TrimSpace(m[1])
			continue
		}
		if m := nextBindingRE.FindStringSubmatch(line); len(m) == 2 {
			nextBindingState = strings.TrimSpace(m[1])
			continue
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return hosts, nil
}

func loadDHCPDLeases(path string) (map[string]string, time.Time, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("stat dhcpd leases %q: %w", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("open dhcpd leases %q: %w", path, err)
	}
	defer f.Close()

	hosts, err := parseDHCPDLeases(f)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("parse dhcpd leases %q: %w", path, err)
	}
	return hosts, info.ModTime(), nil
}

func (d *DHCPDLeases) reloadIfNeeded() error {
	info, err := os.Stat(d.path)
	if err != nil {
		return fmt.Errorf("stat dhcpd leases %q: %w", d.path, err)
	}

	d.mu.RLock()
	current := d.mtime
	d.mu.RUnlock()
	if !info.ModTime().After(current) {
		return nil
	}

	hosts, mtime, err := loadDHCPDLeases(d.path)
	if err != nil {
		return err
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if !mtime.After(d.mtime) {
		return nil
	}
	d.hosts = hosts
	d.mtime = mtime
	return nil
}

func isActiveLease(bindingState, nextBindingState string) bool {
	if strings.EqualFold(strings.TrimSpace(bindingState), "active") {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(nextBindingState), "active")
}
