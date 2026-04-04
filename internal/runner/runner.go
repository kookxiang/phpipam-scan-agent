package runner

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"phpipam-scan-agent/internal/api"
	"phpipam-scan-agent/internal/config"
	"phpipam-scan-agent/internal/model"
	"phpipam-scan-agent/internal/planner"
	"phpipam-scan-agent/internal/probe"
	"phpipam-scan-agent/internal/resolver"
)

type Mode string

const (
	ModeUpdate   Mode = "update"
	ModeDiscover Mode = "discover"
)

func (m Mode) Validate() error {
	switch m {
	case ModeUpdate, ModeDiscover:
		return nil
	default:
		return fmt.Errorf("invalid mode %q", m)
	}
}

type Scanner struct {
	cfg      config.Config
	client   *api.Client
	prober   probe.Prober
	resolver resolver.Resolver
	hostname string
	now      func() time.Time
}

func New(cfg config.Config) (*Scanner, error) {
	httpClient, err := cfg.HTTPClient()
	if err != nil {
		return nil, err
	}
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}
	prober, err := probe.NewICMPv4()
	if err != nil {
		return nil, err
	}

	nameResolver := resolver.Resolver(resolver.ReverseDNS{})
	if cfg.DHCPDLeasesPath != "" {
		leaseResolver, err := resolver.NewDHCPDLeases(cfg.DHCPDLeasesPath)
		if err != nil {
			return nil, err
		}
		nameResolver = resolver.NewChain(resolver.ReverseDNS{}, leaseResolver)
	}

	return &Scanner{
		cfg:      cfg,
		client:   api.New(cfg.APIBaseURL(), httpClient),
		prober:   prober,
		resolver: nameResolver,
		hostname: hostname,
		now:      time.Now,
	}, nil
}

func (s *Scanner) Run(ctx context.Context, mode Mode) (err error) {
	defer s.prober.Close()

	token, err := s.client.Authenticate(ctx, s.cfg)
	if err != nil {
		return err
	}
	_ = s.hostname

	agent, err := s.client.FindScanAgentByCode(ctx, token, s.cfg.ScanAgentCode)
	if err != nil {
		return err
	}
	log.Printf("authenticated app_id=%s agent=%s agent_id=%s host=%s mode=%s", s.cfg.API.AppID, agent.Name, agent.ID, s.hostname, mode)

	if err := s.client.TouchScanAgent(ctx, token, agent.ID, s.now()); err != nil {
		return err
	}
	defer func() {
		if touchErr := s.client.TouchScanAgent(context.Background(), token, agent.ID, s.now()); touchErr != nil && err == nil {
			err = touchErr
		}
	}()

	jobs, err := s.buildJobs(ctx, token, agent.ID, toModelMode(mode))
	if err != nil {
		return err
	}
	log.Printf("mode %s prepared %d jobs", mode, len(jobs))

	for _, job := range jobs {
		if err := s.runJob(ctx, token, agent.Name, job); err != nil {
			return fmt.Errorf("job %s subnet %s: %w", job.JobID, job.SubnetID, err)
		}
	}
	return nil
}

func (s *Scanner) buildJobs(ctx context.Context, token, agentID string, mode model.Mode) ([]model.Job, error) {
	subnets, err := s.client.FetchAgentSubnets(ctx, token, agentID)
	if err != nil {
		return nil, err
	}

	jobs := make([]model.Job, 0, len(subnets))
	for _, subnet := range subnets {
		if subnet.IsFolder {
			continue
		}
		if mode == model.ModeUpdate && !subnet.PingSubnet {
			continue
		}
		if mode == model.ModeDiscover && !subnet.DiscoverSubnet {
			continue
		}

		slaves, err := s.client.FetchSubnetSlaves(ctx, token, subnet.ID)
		if err != nil {
			return nil, fmt.Errorf("fetch slaves for subnet %s: %w", subnet.ID, err)
		}
		if len(slaves) > 0 {
			continue
		}

		addresses, err := s.client.FetchSubnetAddresses(ctx, token, subnet.ID)
		if err != nil {
			return nil, fmt.Errorf("fetch addresses for subnet %s: %w", subnet.ID, err)
		}

		job, err := toJob(subnet, addresses, mode)
		if err != nil {
			return nil, fmt.Errorf("prepare subnet %s: %w", subnet.ID, err)
		}
		jobs = append(jobs, job)
	}
	return jobs, nil
}

func toJob(subnet model.Subnet, addresses []model.Address, mode model.Mode) (model.Job, error) {
	cidr, err := subnetCIDR(subnet.Subnet, subnet.Mask)
	if err != nil {
		return model.Job{}, err
	}
	job := model.Job{
		JobID:              subnet.ID,
		SubnetID:           subnet.ID,
		CIDR:               cidr,
		Mode:               mode,
		ResolveDNS:         subnet.ResolveDNS,
		ExistingAddressIDs: map[string]string{},
	}
	for _, addr := range addresses {
		if addr.IP == "" {
			continue
		}
		job.ExistingIPs = append(job.ExistingIPs, addr.IP)
		job.ExistingAddressIDs[addr.IP] = addr.ID
		if addr.ExcludePing {
			job.ExcludedIPs = append(job.ExcludedIPs, addr.IP)
		}
	}
	return job, nil
}

func subnetCIDR(subnetRaw, maskRaw string) (string, error) {
	mask, err := strconv.Atoi(maskRaw)
	if err != nil {
		return "", fmt.Errorf("parse subnet mask %q: %w", maskRaw, err)
	}
	subnetRaw = strings.TrimSpace(subnetRaw)
	if addr, err := netip.ParseAddr(subnetRaw); err == nil {
		return fmt.Sprintf("%s/%d", addr.String(), mask), nil
	}
	n, err := strconv.ParseUint(subnetRaw, 10, 32)
	if err != nil {
		return "", fmt.Errorf("parse subnet address %q: %w", subnetRaw, err)
	}
	ip := netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	return fmt.Sprintf("%s/%d", ip.String(), mask), nil
}

func (s *Scanner) runJob(ctx context.Context, token, agentName string, job model.Job) error {
	started := time.Now()
	targets, err := planner.Targets(job)
	if err != nil {
		return err
	}
	log.Printf("job subnet=%s mode=%s cidr=%s targets=%d resolve_dns=%t", job.SubnetID, job.Mode, job.CIDR, len(targets), job.ResolveDNS && s.cfg.EnableReverseDNS)

	aliveHosts, err := s.scanTargets(ctx, job.SubnetID, job.Mode, targets, job.ResolveDNS && s.cfg.EnableReverseDNS)
	if err != nil {
		return err
	}
	log.Printf("job subnet=%s mode=%s alive=%d duration=%s", job.SubnetID, job.Mode, len(aliveHosts), time.Since(started).Round(time.Millisecond))

	now := s.now()
	switch job.Mode {
	case model.ModeUpdate:
		for _, host := range aliveHosts {
			addressID := job.ExistingAddressIDs[host.IP]
			if addressID == "" {
				continue
			}
			if err := s.client.UpdateAddressLastSeen(ctx, token, addressID, now, host.Hostname); err != nil {
				return err
			}
		}
	case model.ModeDiscover:
		for _, host := range aliveHosts {
			if err := s.client.CreateDiscoveredAddress(ctx, token, job.SubnetID, host, agentName, now); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unsupported mode %q", job.Mode)
	}

	return s.client.UpdateSubnetScanTime(ctx, token, job.SubnetID, job.Mode, now)
}

func (s *Scanner) scanTargets(ctx context.Context, subnetID string, mode model.Mode, targets []netip.Addr, reverseDNS bool) ([]model.AliveHost, error) {
	if len(targets) == 0 {
		return nil, nil
	}

	type outcome struct {
		host model.AliveHost
		ip   string
		err  error
	}

	jobs := make(chan netip.Addr)
	results := make(chan outcome, len(targets))
	workers := s.cfg.Concurrency
	if workers > len(targets) {
		workers = len(targets)
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				probeCtx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
				res, err := s.prober.Probe(probeCtx, ip)
				cancel()
				if err != nil {
					results <- outcome{ip: ip.String(), err: fmt.Errorf("probe %s: %w", ip, err)}
					continue
				}
				if !res.Alive {
					results <- outcome{ip: ip.String()}
					continue
				}

				host := model.AliveHost{
					IP:    ip.String(),
					RTTMS: res.RTT.Milliseconds(),
				}
				if reverseDNS {
					dnsCtx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
					name, err := s.resolver.Lookup(dnsCtx, ip)
					cancel()
					if err == nil {
						host.Hostname = name
					}
				}
				results <- outcome{ip: ip.String(), host: host}
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, ip := range targets {
			select {
			case <-ctx.Done():
				return
			case jobs <- ip:
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	alive := make([]model.AliveHost, 0, len(targets))
	processed := 0
	for result := range results {
		processed++
		if result.host.IP != "" {
			alive = append(alive, result.host)
			log.Printf("job subnet=%s mode=%s progress=%d/%d ip=%s status=alive alive=%d", subnetID, mode, processed, len(targets), result.ip, len(alive))
			continue
		}
		if result.err != nil {
			log.Printf("job subnet=%s mode=%s progress=%d/%d ip=%s status=error error=%v alive=%d", subnetID, mode, processed, len(targets), result.ip, result.err, len(alive))
			continue
		}
		if mode == model.ModeDiscover {
			continue
		}
		log.Printf("job subnet=%s mode=%s progress=%d/%d ip=%s status=offline alive=%d", subnetID, mode, processed, len(targets), result.ip, len(alive))
	}
	return alive, nil
}

func toModelMode(mode Mode) model.Mode {
	return model.Mode(mode)
}
