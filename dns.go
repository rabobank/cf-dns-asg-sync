package asgsync

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// DNSProbe is a named additional source of DNS answers.
type DNSProbe struct {
	Name     string
	Resolver Resolver
}

type dnsLookup struct {
	ips []netip.Addr
	err error // A failed probe makes the entire hostname result unusable.
}

func lookupDNS(ctx context.Context, hostname string, probes []DNSProbe, opts DNSOptions) (dnsLookup, error) {
	if probes[0].Resolver == nil {
		return dnsLookup{}, errors.New("DNS lookup requires a default resolver")
	}
	family := "ip4"
	if opts.IPv6 {
		family = "ip"
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var result dnsLookup
	seen := map[netip.Addr]bool{}
	for round := range max(1, opts.Probes) {
		// Sample sequentially so repeated lookups aren't coalesced by net.Resolver.
		for _, probe := range probes {
			err := lookupCtx.Err()
			var answers []netip.Addr
			if err == nil {
				answers, err = probe.Resolver.LookupNetIP(lookupCtx, family, hostname)
			}
			if ctx.Err() != nil {
				return dnsLookup{}, ctx.Err()
			}
			if err == nil {
				err = lookupCtx.Err()
			}
			if err == nil {
				usable := false
				for _, addr := range answers {
					addr = addr.Unmap()
					if addr.Is6() && !opts.IPv6 {
						continue
					}
					allowed := slices.ContainsFunc(opts.PrivateCIDRs, func(p netip.Prefix) bool { return p.Contains(addr) })
					if (!addr.IsGlobalUnicast() && !allowedLinkLocalAddress(addr, opts.PrivateCIDRs)) || addr.Zone() != "" || (restricted(addr) && !allowed) {
						return dnsLookup{}, fmt.Errorf("%s resolved to disallowed address %s", hostname, addr)
					}
					usable = true
					if !seen[addr] {
						seen[addr] = true
						result.ips = append(result.ips, addr)
					}
				}
				if !usable {
					err = errors.New("no usable addresses")
				}
			}
			if err != nil {
				return dnsLookup{err: fmt.Errorf("%s, probe %d: %w", probe.Name, round+1, err)}, nil
			}
		}
	}
	return result, nil
}
