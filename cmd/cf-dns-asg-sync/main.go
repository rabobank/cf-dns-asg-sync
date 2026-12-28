package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	sync "github.com/rkoster/cf-dns-asg-sync"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out, stderr io.Writer) error {
	flags := flag.NewFlagSet("cf-dns-asg-sync", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to the YAML policy (required)")
	dryRun := flags.Bool("dry-run", false, "show planned ASG changes without applying them")
	prune := flags.Bool("prune-existing-asgs", false, "remove unused existing ASG bindings in managed spaces and delete unbound groups")
	credentials := flags.Bool("client-credentials", false, "use CF_USERNAME and CF_PASSWORD as a UAA client ID and secret")
	ipv6 := flags.Bool("ipv6", false, "resolve AAAA records as well as A records")
	dnsProbes := flags.Int("dns-probes", 3, "number of lookups per hostname and DNS resolver")
	timeout := flags.Duration("timeout", 3*time.Minute, "overall reconciliation timeout")
	var extraProbes []sync.DNSProbe
	seenServers := map[string]bool{}
	flags.Func("dns-resolver", "also query this DNS server (IP or IP:port, repeatable)", func(value string) error {
		probe, err := dnsServerProbe(value)
		if err != nil {
			return err
		}
		if !seenServers[probe.Name] {
			seenServers[probe.Name] = true
			extraProbes = append(extraProbes, probe)
		}
		return nil
	})
	var private []netip.Prefix
	flags.Func("allow-private-cidr", "allow resolved private or link-local addresses within this CIDR (repeatable)", func(value string) error {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return err
		}
		private = append(private, p.Masked())
		return nil
	})
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *path == "" || flags.NArg() != 0 || *timeout <= 0 {
		return fmt.Errorf("provide --config and a positive --timeout; see --help")
	}
	if *dnsProbes <= 0 {
		return errors.New("--dns-probes must be positive")
	}
	f, err := os.Open(*path)
	if err != nil {
		return err
	}
	defer f.Close()
	policy, err := sync.ParsePolicy(f)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	resolver := &net.Resolver{PreferGo: true, StrictErrors: true}
	cf, err := sync.NewCloudFoundry(os.Getenv, *credentials)
	if err != nil {
		return err
	}
	dnsOptions := sync.DNSOptions{IPv6: *ipv6, PrivateCIDRs: private, Probes: *dnsProbes, AdditionalProbes: extraProbes}
	return sync.SyncWithOptions(ctx, cf, policy, resolver, dnsOptions, sync.SyncOptions{DryRun: *dryRun, PruneExistingASGs: *prune}, out)
}

func dnsServerProbe(value string) (sync.DNSProbe, error) {
	server, err := netip.ParseAddrPort(value)
	if err != nil {
		addr, addrErr := netip.ParseAddr(value)
		if addrErr != nil {
			return sync.DNSProbe{}, fmt.Errorf("expected a DNS server IP or IP:port, got %q", value)
		}
		server = netip.AddrPortFrom(addr, 53)
	}
	if server.Port() == 0 {
		return sync.DNSProbe{}, errors.New("DNS server port must be nonzero")
	}
	address := server.String()
	return sync.DNSProbe{Name: address, Resolver: &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, address)
		},
	}}, nil
}
