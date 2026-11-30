// Command check checks one IP address or domain against the built-in lists
// and prints the report as JSON. It queries the real lists: run it only
// within their usage terms, through your own resolver.
//
//	go run github.com/afluem/reputation/examples/check -resolver 127.0.0.1 192.0.2.10
//
// SPAMHAUS_DQS_KEY, when set, selects the Spamhaus Data Query Service
// instead of the public mirrors.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/afluem/reputation"
)

func main() {
	resolver := flag.String("resolver", "", "comma-separated resolver addresses; empty means /etc/resolv.conf")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: check [-resolver addr[,addr]] <ip-or-domain>")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(flag.Arg(0), *resolver); err != nil {
		fmt.Fprintln(os.Stderr, "check:", err)
		os.Exit(1)
	}
}

func run(target, resolver string) error {
	zen, dbl := reputation.SpamhausZEN(), reputation.SpamhausDBL()
	if key := os.Getenv("SPAMHAUS_DQS_KEY"); key != "" {
		zen, dbl = reputation.SpamhausZENDQS(key), reputation.SpamhausDBLDQS(key)
	}
	cfg := reputation.Config{Providers: []reputation.Provider{
		zen, dbl, reputation.SpamCop(), reputation.PSBL(), reputation.Mailspike(),
		reputation.SpamEatingMonkey(), reputation.SpamEatingMonkeyIPv6(),
		reputation.NordSpam(), reputation.NordSpamDBL(), reputation.SURBL(),
	}}
	if resolver != "" {
		cfg.Resolver = reputation.Nameservers(strings.Split(resolver, ","))
	}
	checker, err := reputation.New(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var report *reputation.Report
	if addr, perr := netip.ParseAddr(target); perr == nil {
		report, err = checker.CheckIP(ctx, addr)
	} else {
		report, err = checker.CheckDomain(ctx, target)
	}
	if report != nil {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if eerr := enc.Encode(report); eerr != nil {
			return eerr
		}
	}
	return err
}
