package reputation_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/afluem/reputation"
)

// answers is a Resolver for the examples: it answers the A records it
// holds, the "*" entry for any other name when present, and NXDOMAIN
// otherwise. A real program leaves Config.Resolver nil or sets
// reputation.Nameservers.
type answers map[string][]string

func (a answers) LookupA(_ context.Context, name string) (*reputation.Response, error) {
	records, ok := a[name]
	if !ok {
		records, ok = a["*"]
	}
	if !ok {
		return &reputation.Response{Server: "192.0.2.53:53", RCode: reputation.RCodeNXDomain}, nil
	}
	resp := &reputation.Response{Server: "192.0.2.53:53", RCode: reputation.RCodeNoError}
	for _, s := range records {
		resp.Addrs = append(resp.Addrs, netip.MustParseAddr(s))
	}
	return resp, nil
}

var workingLists = answers{
	"2.0.0.127.zen.spamhaus.org.":         {"127.0.0.2", "127.0.0.4", "127.0.0.10"},
	"2.0.0.127.bl.spamcop.net.":           {"127.0.0.2"},
	"dbltest.com.dbl.spamhaus.org.":       {"127.0.1.2"},
	"7.113.0.203.zen.spamhaus.org.":       {"127.0.0.9", "127.0.0.2"},
	"phish.example.net.dbl.spamhaus.org.": {"127.0.1.4"},
}

func Example() {
	checker, err := reputation.New(reputation.Config{
		Providers: []reputation.Provider{reputation.SpamhausZEN(), reputation.SpamCop()},
		Resolver:  workingLists,
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	report, err := checker.CheckIP(context.Background(), netip.MustParseAddr("203.0.113.7"))
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(report)
	fmt.Println("complete:", report.Complete())
	for _, res := range report.Listed() {
		fmt.Println(res.Provider, res.Remediation)
	}
	// Output:
	// 203.0.113.7 (ipv4)
	//   spamhaus-zen listed: sbl, drop (127.0.0.2, 127.0.0.9)
	//   spamcop not_listed
	// complete: true
	// spamhaus-zen https://check.spamhaus.org/query/ip/203.0.113.7
}

func ExampleChecker_CheckDomain() {
	checker, err := reputation.New(reputation.Config{
		Providers: []reputation.Provider{reputation.SpamhausDBL()},
		Resolver:  workingLists,
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	report, err := checker.CheckDomain(context.Background(), "Phish.Example.NET.")
	if err != nil {
		fmt.Println(err)
		return
	}
	res := report.Results[0]
	fmt.Println(report.Target, res.Status, res.Categories())
	fmt.Println(res.Answers[0].Meaning)
	// Output:
	// phish.example.net listed [phish]
	// Phishing domain.
}

func ExampleChecker_CheckIP_invalidTarget() {
	checker, _ := reputation.New(reputation.Config{
		Providers: []reputation.Provider{reputation.SpamhausZEN()},
		Resolver:  workingLists,
	})
	_, err := checker.CheckIP(context.Background(), netip.MustParseAddr("10.1.2.3"))
	fmt.Println(errors.Is(err, reputation.ErrInvalidTarget))
	fmt.Println(err)
	// Output:
	// true
	// reputation: invalid target: "10.1.2.3" is in 10.0.0.0/8 (Private-Use, RFC 1918), which is not globally reachable, so no list can say anything about it; check the public address your mail leaves from
}

// A resolver that a list blocks may answer NXDOMAIN for every name. The
// check of the always-listed test entry catches it, and the result is
// unknown instead of not listed.
func Example_blockedResolver() {
	checker, _ := reputation.New(reputation.Config{
		Providers: []reputation.Provider{reputation.SpamhausZEN()},
		Resolver:  answers{},
	})
	report, _ := checker.CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	res := report.Results[0]
	fmt.Println(res.Status, res.Reason)
	fmt.Println(res.Err)
	// Output:
	// unknown unverified
	// the list's test entry 127.0.0.2, which it always lists, was not listed either, so the negative answer cannot be trusted: the provider may refuse this resolver, or the list may be offline
}

// One list refuses the resolver with its documented error code; the other
// answers. The refusal is an error, never a listing, and the report says
// coverage is incomplete.
func Example_partialFailure() {
	resolver := answers{
		"10.2.0.192.zen.spamhaus.org.": {"127.255.255.254"},
		"2.0.0.127.bl.spamcop.net.":    {"127.0.0.2"},
	}
	checker, _ := reputation.New(reputation.Config{
		Providers: []reputation.Provider{reputation.SpamhausZEN(), reputation.SpamCop()},
		Resolver:  resolver,
	})
	report, _ := checker.CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	for _, res := range report.Results {
		fmt.Println(res)
	}
	fmt.Println("listed:", len(report.Listed()), "complete:", report.Complete())
	// Output:
	// spamhaus-zen error access_denied: the list answered 127.255.255.254, an error code: Query via a public or open resolver, or from generic unattributable rDNS: query through your own resolver, or use a DQS key.
	// spamcop not_listed
	// listed: 0 complete: false
}

func ExampleProvider() {
	list := reputation.Provider{
		Name: "example-dnsbl",
		Zone: "dnsbl.example.org",
		IPv4: true,
		Codes: []reputation.Code{
			{Addr: netip.MustParseAddr("127.0.0.2"), Category: "spam", Meaning: "Sent spam to our traps."},
			{Addr: netip.MustParseAddr("127.0.0.3"), Category: "dynamic", Meaning: "Dynamic address space."},
			{Addr: netip.MustParseAddr("127.0.0.255"), Error: reputation.ReasonRateLimited, Meaning: "Over the free query limit."},
		},
		Remediation: "https://dnsbl.example.org/lookup?ip={target}",
	}
	checker, err := reputation.New(reputation.Config{
		Providers: []reputation.Provider{list},
		Resolver: answers{
			"2.0.0.127.dnsbl.example.org.":   {"127.0.0.2"},
			"7.113.0.203.dnsbl.example.org.": {"127.0.0.3"},
		},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	report, _ := checker.CheckIP(context.Background(), netip.MustParseAddr("203.0.113.7"))
	fmt.Println(report.Results[0])
	fmt.Println(report.Results[0].Remediation)
	// Output:
	// example-dnsbl listed: dynamic (127.0.0.3)
	// https://dnsbl.example.org/lookup?ip=203.0.113.7
}

func ExampleNew_invalidProvider() {
	_, err := reputation.New(reputation.Config{
		Providers: []reputation.Provider{{
			Name:  "example-dnsbl",
			Zone:  "dnsbl.example.org",
			IPv4:  true,
			Codes: []reputation.Code{{Addr: netip.MustParseAddr("192.0.2.1"), Category: "spam", Meaning: "Spam."}},
		}},
		Resolver: answers{},
	})
	fmt.Println(err)
	// Output: reputation: invalid configuration: provider example-dnsbl: Codes[0]: value 192.0.2.1 is not in 127.0.0.0/8
}
