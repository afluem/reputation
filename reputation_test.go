package reputation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	zenQuery       = "10.2.0.192.zen.spamhaus.org."
	zenListedTest  = "2.0.0.127.zen.spamhaus.org."
	zenUnlisted    = "1.0.0.127.zen.spamhaus.org."
	sourceRFC6471  = "RFC 6471 section 3.3"
	sourceSpamhaus = "https://www.spamhaus.org/faqs/dnsbl-usage/"
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func TestCheckIPOutcomes(t *testing.T) {
	type setup func(f *fakeResolver)
	cases := []struct {
		name     string
		source   string
		setup    setup
		status   Status
		reason   Reason
		errHas   string
		answers  []string
		category []string
		test     string
	}{
		{
			name:   "not listed, confirmed by the listed test entry",
			source: "RFC 5782 sections 2.1 and 5",
			setup:  func(f *fakeResolver) {},
			status: StatusNotListed, test: zenListedTest,
		},
		{
			name:   "listed with several codes in any order, confirmed by the unlisted test entry",
			source: "https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/040-dqs-queries.html",
			setup: func(f *fakeResolver) {
				f.listed(zenQuery, "127.0.0.4", "127.0.0.2", "127.0.0.9", "127.0.0.2")
			},
			status: StatusListed, answers: []string{"127.0.0.2", "127.0.0.4", "127.0.0.9"},
			category: []string{"sbl", "xbl", "drop"}, test: zenUnlisted,
		},
		{
			name:   "open resolver code is an error, not a listing",
			source: "https://www.spamhaus.org/resource-hub/dnsbl/using-our-public-mirrors-check-your-return-codes-now/",
			setup:  func(f *fakeResolver) { f.listed(zenQuery, "127.255.255.254") },
			status: StatusError, reason: ReasonAccessDenied, errHas: "public or open resolver",
		},
		{
			name:   "excessive queries code",
			source: sourceSpamhaus,
			setup:  func(f *fakeResolver) { f.listed(zenQuery, "127.255.255.255") },
			status: StatusError, reason: ReasonRateLimited,
		},
		{
			name:   "unassigned code in the error range",
			source: sourceSpamhaus,
			setup:  func(f *fakeResolver) { f.listed(zenQuery, "127.255.255.253") },
			status: StatusError, reason: ReasonProviderError,
		},
		{
			name:   "an error code wins over a listing in the same answer",
			source: "design decision: no provider documents mixed answers",
			setup:  func(f *fakeResolver) { f.listed(zenQuery, "127.0.0.2", "127.255.255.254") },
			status: StatusError, reason: ReasonAccessDenied,
		},
		{
			name:   "undocumented code alone is unknown",
			source: "spec: an undocumented response code is not evidence of a listing",
			setup:  func(f *fakeResolver) { f.listed(zenQuery, "127.0.0.99") },
			status: StatusUnknown, reason: ReasonUndocumentedCode, errHas: "127.0.0.99", answers: []string{"127.0.0.99"},
		},
		{
			name:   "undocumented code next to a documented listing stays visible",
			source: "RFC 5782 section 2.3",
			setup:  func(f *fakeResolver) { f.listed(zenQuery, "127.0.0.99", "127.0.0.2") },
			status: StatusListed, answers: []string{"127.0.0.2", "127.0.0.99"}, category: []string{"sbl"},
		},
		{
			name:   "answer outside 127/8, as when SpamCop's domain lapsed in 2021",
			source: sourceRFC6471,
			setup:  func(f *fakeResolver) { f.listed(zenQuery, "203.0.113.80") },
			status: StatusError, reason: ReasonUnexpectedAnswer, errHas: "outside 127.0.0.0/8",
		},
		{
			name:   "negative answer while the listed test entry is NXDOMAIN: a blocked resolver",
			source: sourceSpamhaus,
			setup: func(f *fakeResolver) {
				f.reply(zenListedTest, &Response{RCode: RCodeNXDomain, SOA: "zen.spamhaus.org."})
			},
			status: StatusUnknown, reason: ReasonUnverified, errHas: "127.0.0.2", test: zenListedTest,
		},
		{
			name:   "negative answer while the listed test entry returns the open resolver code",
			source: sourceSpamhaus,
			setup:  func(f *fakeResolver) { f.listed(zenListedTest, "127.255.255.254") },
			status: StatusError, reason: ReasonAccessDenied, errHas: "test entry 127.0.0.2", test: zenListedTest,
		},
		{
			name:   "listing while the unlisted test entry is listed too: a list answering everything",
			source: sourceRFC6471,
			setup: func(f *fakeResolver) {
				f.listed(zenQuery, "127.0.0.2")
				f.listed(zenUnlisted, "127.0.0.2")
			},
			status: StatusUnknown, reason: ReasonUnverified, errHas: "every query", test: zenUnlisted,
		},
		{
			name:   "SERVFAIL with an extended error",
			source: "RFC 9520 section 2",
			setup: func(f *fakeResolver) {
				f.reply(zenQuery, &Response{RCode: RCodeServFail, ExtendedErrors: []ExtendedError{{Code: 22, Text: "no reachable authority"}}})
			},
			status: StatusError, reason: ReasonServFail, errHas: "EDE 22 (No Reachable Authority)",
		},
		{
			name:   "REFUSED",
			source: "RFC 1035 section 4.1.1",
			setup:  func(f *fakeResolver) { f.reply(zenQuery, &Response{RCode: RCodeRefused}) },
			status: StatusError, reason: ReasonRefused,
		},
		{
			name:   "FORMERR",
			source: "RFC 1035 section 4.1.1",
			setup:  func(f *fakeResolver) { f.reply(zenQuery, &Response{RCode: RCodeFormErr}) },
			status: StatusError, reason: ReasonRCode, errHas: "FORMERR",
		},
		{
			name:   "malformed response",
			source: "design section 6",
			setup: func(f *fakeResolver) {
				f.set(zenQuery, fakeReply{err: fmt.Errorf("%w: truncated A record", ErrMalformedResponse)})
			},
			status: StatusError, reason: ReasonMalformed,
		},
		{
			name:   "network failure",
			source: "design section 6",
			setup: func(f *fakeResolver) {
				f.set(zenQuery, fakeReply{err: &net.OpError{Op: "dial", Net: "udp", Err: errors.New("connection refused")}})
			},
			status: StatusError, reason: ReasonNetwork,
		},
		{
			name:   "a resolver that returns neither a response nor an error",
			source: "Resolver contract",
			setup:  func(f *fakeResolver) { f.set(zenQuery, fakeReply{}) },
			status: StatusError, reason: ReasonMalformed,
		},
		{
			name:   "NXDOMAIN with EDE 15 Blocked comes from the resolver's policy",
			source: "RFC 8914 section 4.16",
			setup: func(f *fakeResolver) {
				f.reply(zenQuery, &Response{RCode: RCodeNXDomain, ExtendedErrors: []ExtendedError{{Code: 15}}})
			},
			status: StatusUnknown, reason: ReasonFiltered,
		},
		{
			name:   "NXDOMAIN with the root SOA, as an ISP resolver answered live",
			source: "research report, live run 00:08 UTC",
			setup:  func(f *fakeResolver) { f.reply(zenQuery, &Response{RCode: RCodeNXDomain, SOA: "."}) },
			status: StatusUnknown, reason: ReasonFiltered, errHas: `"."`,
		},
		{
			name:   "NXDOMAIN with the SOA of an unrelated zone",
			source: "RFC 2308 section 3",
			setup:  func(f *fakeResolver) { f.reply(zenQuery, &Response{RCode: RCodeNXDomain, SOA: "resolver.example."}) },
			status: StatusUnknown, reason: ReasonFiltered,
		},
		{
			name:   "stale NXDOMAIN",
			source: "RFC 8914 section 4.20",
			setup: func(f *fakeResolver) {
				f.reply(zenQuery, &Response{RCode: RCodeNXDomain, SOA: "zen.spamhaus.org.", ExtendedErrors: []ExtendedError{{Code: 19}}})
			},
			status: StatusUnknown, reason: ReasonStale,
		},
		{
			name:   "NODATA with the zone's SOA is a negative answer",
			source: "RFC 2308 section 2.2",
			setup:  func(f *fakeResolver) { f.reply(zenQuery, &Response{RCode: RCodeNoError, SOA: "zen.spamhaus.org."}) },
			status: StatusNotListed, test: zenListedTest,
		},
		{
			name:   "NXDOMAIN with the SOA of a parent of the zone",
			source: "RFC 2308 section 3",
			setup:  func(f *fakeResolver) { f.reply(zenQuery, &Response{RCode: RCodeNXDomain, SOA: "spamhaus.org."}) },
			status: StatusNotListed,
		},
		{
			name:   "NXDOMAIN without an SOA",
			source: "design section 6, step 5",
			setup:  func(f *fakeResolver) { f.reply(zenQuery, &Response{RCode: RCodeNXDomain}) },
			status: StatusNotListed,
		},
		{
			name:   "CNAME out of the zone",
			source: "research report, outcome table",
			setup: func(f *fakeResolver) {
				f.reply(zenQuery, &Response{RCode: RCodeNoError, CNAMEs: []string{"parking.example."}, Addrs: addrs("127.0.0.2")})
			},
			status: StatusError, reason: ReasonUnexpectedAnswer, errHas: "parking.example.",
		},
		{
			name:   "CNAME inside the zone",
			source: "RFC 5782 section 2.3",
			setup: func(f *fakeResolver) {
				f.reply(zenQuery, &Response{RCode: RCodeNoError, CNAMEs: []string{"shared.zen.spamhaus.org."}, Addrs: addrs("127.0.0.2")})
			},
			status: StatusListed, answers: []string{"127.0.0.2"}, category: []string{"sbl"},
		},
		{
			name:   "XBL codes 127.0.0.5 to .7 are reserved, not documented listings",
			source: "https://www.spamhaus.org/blocklists/exploits-blocklist/",
			setup:  func(f *fakeResolver) { f.listed(zenQuery, "127.0.0.5") },
			status: StatusUnknown, reason: ReasonUndocumentedCode,
		},
		{
			name:   "NXDOMAIN together with A records",
			source: "RFC 1035 section 4.1.1",
			setup: func(f *fakeResolver) {
				f.reply(zenQuery, &Response{RCode: RCodeNXDomain, Addrs: addrs("127.0.0.2"), SOA: "zen.spamhaus.org."})
			},
			status: StatusError, reason: ReasonUnexpectedAnswer, errHas: "contradict",
		},
		{
			name:   "NXDOMAIN through a CNAME out of the zone",
			source: "RFC 6604",
			setup: func(f *fakeResolver) {
				f.reply(zenQuery, &Response{RCode: RCodeNXDomain, CNAMEs: []string{"parking.example."}})
			},
			status: StatusError, reason: ReasonUnexpectedAnswer,
		},
		{
			name:   "a listing served from a stale cache",
			source: "RFC 8914 section 4.4",
			setup: func(f *fakeResolver) {
				f.reply(zenQuery, &Response{RCode: RCodeNoError, Addrs: addrs("127.0.0.2"), ExtendedErrors: []ExtendedError{{Code: 3}}})
			},
			status: StatusUnknown, reason: ReasonStale,
		},
		{
			name:   "a listing the resolver forged",
			source: "RFC 8914 section 4.5",
			setup: func(f *fakeResolver) {
				f.reply(zenQuery, &Response{RCode: RCodeNoError, Addrs: addrs("127.0.0.2"), ExtendedErrors: []ExtendedError{{Code: 4}}})
			},
			status: StatusUnknown, reason: ReasonFiltered,
		},
		{
			name:   "the test entry is answered by another server than the query",
			source: "design section 6: the test entry must go through the same resolver",
			setup: func(f *fakeResolver) {
				f.reply(zenListedTest, &Response{Server: "192.0.2.54:53", RCode: RCodeNoError, Addrs: addrs("127.0.0.2")})
			},
			status: StatusUnknown, reason: ReasonUnverified, errHas: "192.0.2.54:53",
		},
		{
			name:   "the test entry times out",
			source: "spec: a timeout is not evidence of a clean reputation",
			setup:  func(f *fakeResolver) { f.set(zenListedTest, fakeReply{wait: true}) },
			status: StatusError, reason: ReasonTimeout, errHas: "test entry 127.0.0.2",
		},
		{
			name:   "the query times out",
			source: "spec: a timeout is not evidence of a clean reputation",
			setup:  func(f *fakeResolver) { f.set(zenQuery, fakeReply{wait: true}) },
			status: StatusError, reason: ReasonTimeout, errHas: "no answer within 50ms",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := healthy(t, SpamhausZEN())
			tc.setup(f)
			c, err := New(Config{Providers: []Provider{SpamhausZEN()}, Resolver: f, Timeout: 50 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			report, err := c.CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
			if err != nil {
				t.Fatalf("CheckIP: %v", err)
			}
			res := report.Results[0]
			if res.Status != tc.status || res.Reason != tc.reason {
				t.Fatalf("got %s %s (%v), want %s %s; source: %s", res.Status, res.Reason, res.Err, tc.status, tc.reason, tc.source)
			}
			definitive := res.Status == StatusListed || res.Status == StatusNotListed
			if definitive != (res.Err == nil) {
				t.Errorf("Err = %v for status %s", res.Err, res.Status)
			}
			if tc.errHas != "" && (res.Err == nil || !strings.Contains(res.Err.Error(), tc.errHas)) {
				t.Errorf("Err = %v, want it to mention %q", res.Err, tc.errHas)
			}
			if tc.answers != nil {
				var got []string
				for _, a := range res.Answers {
					got = append(got, a.Addr.String())
				}
				if !slices.Equal(got, tc.answers) {
					t.Errorf("answers %v, want %v", got, tc.answers)
				}
			}
			if tc.category != nil && !slices.Equal(res.Categories(), tc.category) {
				t.Errorf("categories %v, want %v", res.Categories(), tc.category)
			}
			if res.Status != StatusListed && res.Categories() != nil {
				t.Errorf("categories %v on a %s result", res.Categories(), res.Status)
			}
			if tc.test != "" && (res.Test == nil || res.Test.Name != tc.test) {
				t.Errorf("test lookup %+v, want %s", res.Test, tc.test)
			}
			if res.Query == nil || res.Query.Name != zenQuery {
				t.Errorf("query %+v, want %s", res.Query, zenQuery)
			}
			if wantURL := res.Status == StatusListed; wantURL != (res.Remediation != "") {
				t.Errorf("remediation %q for status %s", res.Remediation, res.Status)
			}
			if report.Complete() != definitive {
				t.Errorf("Complete() = %v for status %s", report.Complete(), res.Status)
			}
		})
	}
}

func TestListedResult(t *testing.T) {
	f := healthy(t, SpamhausZEN())
	f.listed(zenQuery, "127.0.0.2")
	report, err := newChecker(t, f, SpamhausZEN()).CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	res := report.Results[0]
	if res.Remediation != "https://check.spamhaus.org/query/ip/192.0.2.10" {
		t.Errorf("remediation %q", res.Remediation)
	}
	if got := res.String(); got != "spamhaus-zen listed: sbl (127.0.0.2)" {
		t.Errorf("String() = %q", got)
	}
	if got := report.Listed(); len(got) != 1 || got[0].Provider != "spamhaus-zen" {
		t.Errorf("Listed() = %v", got)
	}
}

func TestUnsupported(t *testing.T) {
	ps := []Provider{SpamhausZEN(), SpamhausDBL(), SpamCop()}
	f := healthy(t, ps...)
	c := newChecker(t, f, ps...)

	report, err := c.CheckIP(context.Background(), netip.MustParseAddr("2001:db8::10"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Status{StatusNotListed, StatusUnsupported, StatusUnsupported}
	for i, res := range report.Results {
		if res.Status != want[i] {
			t.Errorf("%s: %s %s, want %s", res.Provider, res.Status, res.Reason, want[i])
		}
		if res.Status == StatusUnsupported && (res.Reason != ReasonUnsupportedTarget || res.Query != nil) {
			t.Errorf("%s: reason %s, query %v", res.Provider, res.Reason, res.Query)
		}
	}
	for _, q := range f.sent() {
		if strings.Contains(q, "spamcop") || strings.Contains(q, "dbl") {
			t.Errorf("query %s sent to a provider that does not take IPv6", q)
		}
	}
	if !report.Complete() {
		t.Error("Complete() = false: unsupported_target results must not count against it")
	}
	ipOnly := newChecker(t, f, SpamCop())
	report, err = ipOnly.CheckIP(context.Background(), netip.MustParseAddr("2001:db8::10"))
	if err != nil {
		t.Fatal(err)
	}
	if report.Complete() {
		t.Error("Complete() = true with no definitive result at all")
	}

	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 55) + ".example"
	report, err = c.CheckDomain(context.Background(), long)
	if err != nil {
		t.Fatal(err)
	}
	if res := report.Results[1]; res.Status != StatusUnsupported || res.Reason != ReasonQueryTooLong {
		t.Errorf("long name: %s %s", res.Status, res.Reason)
	}
}

func TestQueryConstruction(t *testing.T) {
	ugly := Provider{Name: "ugly", Zone: "ugly.example.com", IPv4: true, IPv6: true, Domains: true,
		Codes: []Code{{Addr: netip.MustParseAddr("127.0.0.2"), Category: "listed", Meaning: "Listed."}}}
	cases := []struct {
		target string
		check  func(c *Checker) (*Report, error)
		query  string
		test   string
	}{
		{"192.0.2.99 (RFC 5782 section 2.1)", func(c *Checker) (*Report, error) {
			return c.CheckIP(context.Background(), netip.MustParseAddr("192.0.2.99"))
		}, "99.2.0.192.ugly.example.com.", "2.0.0.127.ugly.example.com."},
		{"2001:db8:1:2:3:4:567:89ab (RFC 5782 section 2.4)", func(c *Checker) (*Report, error) {
			return c.CheckIP(context.Background(), netip.MustParseAddr("2001:db8:1:2:3:4:567:89ab"))
		}, "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ugly.example.com.",
			"2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ugly.example.com."},
		{"IPv4-mapped address is checked as IPv4", func(c *Checker) (*Report, error) {
			return c.CheckIP(context.Background(), netip.MustParseAddr("::ffff:192.0.2.99"))
		}, "99.2.0.192.ugly.example.com.", "2.0.0.127.ugly.example.com."},
		{"NAT64 address is checked as the IPv4 it carries", func(c *Checker) (*Report, error) {
			return c.CheckIP(context.Background(), netip.MustParseAddr("64:ff9b::c000:263"))
		}, "99.2.0.192.ugly.example.com.", "2.0.0.127.ugly.example.com."},
		{"domain, uppercase with a trailing dot (RFC 5782 section 3)", func(c *Checker) (*Report, error) {
			return c.CheckDomain(context.Background(), "Mail.Example.COM.")
		}, "mail.example.com.ugly.example.com.", "test.ugly.example.com."},
		{"internationalized domain", func(c *Checker) (*Report, error) {
			return c.CheckDomain(context.Background(), "Bücher.example")
		}, "xn--bcher-kva.example.ugly.example.com.", "test.ugly.example.com."},
	}
	for _, tc := range cases {
		t.Run(tc.target, func(t *testing.T) {
			f := healthy(t, ugly)
			report, err := tc.check(newChecker(t, f, ugly))
			if err != nil {
				t.Fatal(err)
			}
			if got := f.sent(); !slices.Equal(got, []string{tc.query, tc.test}) {
				t.Errorf("queries %v, want [%s %s]", got, tc.query, tc.test)
			}
			if res := report.Results[0]; res.Status != StatusNotListed {
				t.Errorf("status %s %s %v", res.Status, res.Reason, res.Err)
			}
		})
	}
}

func TestReportTarget(t *testing.T) {
	ugly := Provider{Name: "ugly", Zone: "ugly.example.com", IPv4: true, IPv6: true, Domains: true,
		Codes: []Code{{Addr: netip.MustParseAddr("127.0.0.2"), Category: "listed", Meaning: "Listed."}}}
	c := newChecker(t, healthy(t, ugly), ugly)
	for in, want := range map[string][2]string{
		"::ffff:192.0.2.1": {"192.0.2.1", "ipv4"},
		"2001:DB8::1":      {"2001:db8::1", "ipv6"},
	} {
		r, err := c.CheckIP(context.Background(), netip.MustParseAddr(in))
		if err != nil {
			t.Fatal(err)
		}
		if r.Target != want[0] || string(r.Type) != want[1] {
			t.Errorf("%s: target %s %s, want %v", in, r.Target, r.Type, want)
		}
	}
	r, err := c.CheckDomain(context.Background(), "Bücher.Example.")
	if err != nil {
		t.Fatal(err)
	}
	if r.Target != "xn--bcher-kva.example" || r.Type != TargetDomain {
		t.Errorf("domain target %s %s", r.Target, r.Type)
	}
}

func TestDBL(t *testing.T) {
	f := healthy(t, SpamhausDBL())
	f.listed("dbltest.com.dbl.spamhaus.org.", "127.0.1.2")
	f.listed("phish.example.net.dbl.spamhaus.org.", "127.0.1.4")
	f.listed("abused.example.net.dbl.spamhaus.org.", "127.0.1.150")
	f.listed("ip.example.net.dbl.spamhaus.org.", "127.0.1.255")
	c := newChecker(t, f, SpamhausDBL())
	for name, want := range map[string]string{
		"phish.example.net":   "listed phish",
		"abused.example.net":  "listed abused_legit",
		"ip.example.net":      "error provider_error",
		"example.org":         "not_listed ",
		"Phish.Example.Net.":  "listed phish",
		"clean.example.net.":  "not_listed ",
		"sub.dbltest.example": "not_listed ",
	} {
		r, err := c.CheckDomain(context.Background(), name)
		if err != nil {
			t.Fatal(err)
		}
		res := r.Results[0]
		got := string(res.Status) + " "
		if res.Status == StatusListed {
			got += strings.Join(res.Categories(), ",")
		} else {
			got += string(res.Reason)
		}
		if got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
		if res.Status == StatusNotListed && res.Test.Name != "dbltest.com.dbl.spamhaus.org." {
			t.Errorf("%s: test entry %s", name, res.Test.Name)
		}
		if res.Status == StatusListed && res.Test.Name != "example.com.dbl.spamhaus.org." {
			t.Errorf("%s: test entry %s", name, res.Test.Name)
		}
	}
}

func TestZENIPv6TestEntry(t *testing.T) {
	f := healthy(t, SpamhausZEN())
	report, err := newChecker(t, f, SpamhausZEN()).CheckIP(context.Background(), netip.MustParseAddr("2001:db8::25"))
	if err != nil {
		t.Fatal(err)
	}
	want := "9.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.zen.spamhaus.org."
	if res := report.Results[0]; res.Status != StatusNotListed || res.Test.Name != want {
		t.Errorf("status %s, test %s, want %s", res.Status, res.Test.Name, want)
	}
}

func TestResultDuration(t *testing.T) {
	f := healthy(t, SpamhausZEN())
	f.set(zenQuery, fakeReply{delay: 5 * time.Millisecond, resp: &Response{RCode: RCodeNXDomain}})
	report, err := newChecker(t, f, SpamhausZEN()).CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	if d := report.Results[0].Duration; d < 5*time.Millisecond {
		t.Errorf("Result.Duration = %v, want at least 5ms", d)
	}
}

func TestKeyInEvidence(t *testing.T) {
	const key = "abcdefghijklmnopqrstuvwxyz"
	p := SpamhausZENDQS(strings.ToUpper(key))
	f := healthy(t, p)
	target := "10.2.0.192." + key + ".zen.dq.spamhaus.net."
	f.reply(target, &Response{Server: "192.0.2.53:53", RCode: RCodeNoError, Addrs: addrs("127.0.0.2"),
		CNAMEs: []string{"shared." + key + ".zen.dq.spamhaus.net."}, ExtendedErrors: []ExtendedError{{Code: 0, Text: "key " + strings.ToUpper(key)}}})
	f.reply("1.0.0.127."+key+".zen.dq.spamhaus.net.", &Response{Server: "192.0.2.53:53", RCode: RCodeNXDomain, SOA: key + ".zen.dq.spamhaus.net."})
	report, err := newChecker(t, f, p).CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	if res := report.Results[0]; res.Status != StatusListed {
		t.Fatalf("%s %s %v", res.Status, res.Reason, res.Err)
	}
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(b)), key) {
		t.Errorf("the key appears in the JSON: %s", b)
	}
	if !slices.Contains(f.sent(), target) {
		t.Errorf("the key was not sent in lowercase: %v", f.sent())
	}
}

func TestTestEntryPinnedToNameserver(t *testing.T) {
	var mu sync.Mutex
	dropped := false
	healthyFirst := startServer(t, func(r request) [][]byte {
		mu.Lock()
		defer mu.Unlock()
		if qname(r) == zenQuery && !dropped {
			dropped = true
			return nil
		}
		if qname(r) == zenListedTest {
			return [][]byte{reply(r, replyOpts{answers: []dnsmessage.Resource{aRR(zenListedTest, "127.0.0.2", 60)}})}
		}
		return [][]byte{reply(r, replyOpts{rcode: dnsmessage.RCodeNameError, authority: []dnsmessage.Resource{soaRR("zen.spamhaus.org.", 60, 10)}})}
	})
	blockedSecond := startServer(t, func(r request) [][]byte {
		return [][]byte{reply(r, replyOpts{rcode: dnsmessage.RCodeNameError, authority: []dnsmessage.Resource{soaRR("zen.spamhaus.org.", 60, 10)}})}
	})
	c, err := New(Config{Providers: []Provider{SpamhausZEN()}, Resolver: Nameservers{healthyFirst.addr, blockedSecond.addr}, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	report, err := c.CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	res := report.Results[0]
	if res.Query.Response.Server != blockedSecond.addr || res.Test.Response.Server != blockedSecond.addr {
		t.Errorf("query answered by %s, test entry by %s; both should be %s", res.Query.Response.Server, res.Test.Response.Server, blockedSecond.addr)
	}
	if res.Status != StatusUnknown || res.Reason != ReasonUnverified {
		t.Errorf("%s %s: a negative from a blocked server was confirmed by another server", res.Status, res.Reason)
	}
}

func TestKeyRedaction(t *testing.T) {
	const key = "abcdefghijklmnopqrstuvwxyz"
	p := SpamhausZENDQS(key)
	f := healthy(t, p)
	f.set("10.2.0.192."+key+".zen.dq.spamhaus.net.", fakeReply{err: fmt.Errorf("lookup 10.2.0.192.%s.zen.dq.spamhaus.net.: refused", key)})
	report, err := newChecker(t, f, p).CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	res := report.Results[0]
	if res.Zone != "<key>.zen.dq.spamhaus.net" || res.Query.Name != "10.2.0.192.<key>.zen.dq.spamhaus.net." {
		t.Errorf("zone %s, query %s", res.Zone, res.Query.Name)
	}
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), key) || strings.Contains(report.String(), key) {
		t.Errorf("the key appears in the output: %s", b)
	}
	if !strings.Contains(res.Err.Error(), "<key>") {
		t.Errorf("Err = %v", res.Err)
	}
	if !slices.Contains(f.sent(), "10.2.0.192."+key+".zen.dq.spamhaus.net.") {
		t.Errorf("the key was not sent: %v", f.sent())
	}
}

func TestPartialFailure(t *testing.T) {
	ps := []Provider{SpamhausZEN(), SpamCop()}
	f := healthy(t, ps...)
	f.listed("10.2.0.192.bl.spamcop.net.", "127.0.0.2")
	f.set(zenQuery, fakeReply{wait: true})
	c, err := New(Config{Providers: ps, Resolver: f, Timeout: 30 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	report, err := c.CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatalf("a provider timeout is a result, not an error: %v", err)
	}
	if got := report.Results[0]; got.Status != StatusError || got.Reason != ReasonTimeout {
		t.Errorf("zen: %s %s", got.Status, got.Reason)
	}
	if got := report.Results[1]; got.Status != StatusListed {
		t.Errorf("spamcop: %s %s", got.Status, got.Reason)
	}
	if report.Complete() || len(report.Listed()) != 1 {
		t.Errorf("Complete %v, Listed %v", report.Complete(), report.Listed())
	}
}

func TestCancellation(t *testing.T) {
	ps := []Provider{SpamCop(), SpamhausZEN()}
	f := healthy(t, ps...)
	f.set(zenQuery, fakeReply{wait: true})
	c := newChecker(t, f, ps...)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for len(f.sent()) < 3 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	report, err := c.CheckIP(ctx, netip.MustParseAddr("192.0.2.10"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if report == nil {
		t.Fatal("report is nil")
	}
	if got := report.Results[0]; got.Status != StatusNotListed {
		t.Errorf("finished result lost: %s %s %v", got.Status, got.Reason, got.Err)
	}
	if got := report.Results[1]; got.Status != StatusError || got.Reason != ReasonCanceled {
		t.Errorf("unfinished result: %s %s", got.Status, got.Reason)
	}

	done, cancelDone := context.WithCancel(context.Background())
	cancelDone()
	report, err = c.CheckIP(done, netip.MustParseAddr("192.0.2.10"))
	if !errors.Is(err, context.Canceled) || report == nil {
		t.Fatalf("canceled before start: report %v, err %v", report, err)
	}
	for _, res := range report.Results {
		if res.Reason != ReasonCanceled || res.Query != nil {
			t.Errorf("%s: %s %v", res.Provider, res.Reason, res.Query)
		}
	}
}

func TestDeadlineIsCancellation(t *testing.T) {
	f := healthy(t, SpamhausZEN())
	f.set(zenQuery, fakeReply{wait: true})
	c := newChecker(t, f, SpamhausZEN())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	report, err := c.CheckIP(ctx, netip.MustParseAddr("192.0.2.10"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if res := report.Results[0]; res.Reason != ReasonCanceled {
		t.Errorf("reason %s", res.Reason)
	}
}

func testProviders(n int) []Provider {
	ps := make([]Provider, n)
	for i := range ps {
		ps[i] = Provider{Name: fmt.Sprintf("list-%d", i), Zone: fmt.Sprintf("list%d.example", i), IPv4: true,
			Codes: []Code{{Addr: netip.MustParseAddr("127.0.0.2"), Category: "listed", Meaning: "Listed."}}}
	}
	return ps
}

func TestOrderAndConcurrencyBound(t *testing.T) {
	ps := testProviders(10)
	f := healthy(t, ps...)
	for i := range ps {
		f.set(fmt.Sprintf("10.2.0.192.list%d.example.", i), fakeReply{
			delay: time.Duration(10-i) * time.Millisecond,
			resp:  &Response{RCode: RCodeNXDomain},
		})
	}
	c, err := New(Config{Providers: ps, Resolver: f, Concurrency: 3})
	if err != nil {
		t.Fatal(err)
	}
	report, err := c.CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	for i, res := range report.Results {
		if res.Provider != ps[i].Name || res.Status != StatusNotListed {
			t.Errorf("result %d: %s %s", i, res.Provider, res.Status)
		}
	}
	if f.peak > 3 {
		t.Errorf("%d lookups ran at once, Concurrency is 3", f.peak)
	}
}

func TestConcurrentUse(t *testing.T) {
	ps := []Provider{SpamhausZEN(), SpamCop()}
	f := healthy(t, ps...)
	f.listed("7.113.0.203.bl.spamcop.net.", "127.0.0.2")
	c := newChecker(t, f, ps...)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			addr := netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", i%8))
			report, err := c.CheckIP(context.Background(), addr)
			if err != nil {
				t.Error(err)
				return
			}
			want := StatusNotListed
			if i%8 == 7 {
				want = StatusListed
			}
			if got := report.Results[1].Status; got != want {
				t.Errorf("%s: spamcop %s, want %s", addr, got, want)
			}
		})
	}
	wg.Wait()
}

func TestNew(t *testing.T) {
	valid := testProviders(1)[0]
	mutate := func(f func(p *Provider)) Provider {
		p := valid
		p.Codes = slices.Clone(valid.Codes)
		f(&p)
		return p
	}
	cases := []struct {
		name string
		cfg  Config
		want string
	}{
		{"no providers", Config{}, "Providers is empty"},
		{"negative timeout", Config{Providers: []Provider{valid}, Timeout: -1}, "Timeout"},
		{"negative concurrency", Config{Providers: []Provider{valid}, Concurrency: -1}, "Concurrency"},
		{"duplicate names", Config{Providers: []Provider{valid, valid}}, "two providers"},
		{"bad name", Config{Providers: []Provider{mutate(func(p *Provider) { p.Name = "Spam Haus" })}}, "Name"},
		{"no targets", Config{Providers: []Provider{mutate(func(p *Provider) { p.IPv4 = false })}}, "at least one of"},
		{"single-label zone", Config{Providers: []Provider{mutate(func(p *Provider) { p.Zone = "localhost" })}}, "Zone"},
		{"zone with underscore", Config{Providers: []Provider{mutate(func(p *Provider) { p.Zone = "a_b.example" })}}, "Zone"},
		{"zone too long for IPv6", Config{Providers: []Provider{mutate(func(p *Provider) {
			p.IPv6 = true
			p.Zone = strings.Repeat("a.", 95) + "example"
		})}}, "IPv6 queries"},
		{"key required", Config{Providers: []Provider{SpamhausZENDQS("")}}, "Key is required"},
		{"key with a dot", Config{Providers: []Provider{SpamhausZENDQS("a.b")}}, "one DNS label"},
		{"no codes", Config{Providers: []Provider{mutate(func(p *Provider) { p.Codes = nil })}}, "at least one listing"},
		{"only error codes", Config{Providers: []Provider{mutate(func(p *Provider) {
			p.Codes = []Code{{Addr: netip.MustParseAddr("127.0.0.2"), Error: ReasonAccessDenied, Meaning: "Refused."}}
		})}}, "at least one listing"},
		{"code outside 127/8", Config{Providers: []Provider{mutate(func(p *Provider) { p.Codes[0].Addr = netip.MustParseAddr("10.0.0.2") })}}, "127.0.0.0/8"},
		{"category and error", Config{Providers: []Provider{mutate(func(p *Provider) { p.Codes[0].Error = ReasonAccessDenied })}}, "not both"},
		{"bad error reason", Config{Providers: []Provider{mutate(func(p *Provider) {
			p.Codes = append(p.Codes, Code{Addr: netip.MustParseAddr("127.0.0.3"), Error: ReasonTimeout, Meaning: "x"})
		})}}, "error reason"},
		{"no meaning", Config{Providers: []Provider{mutate(func(p *Provider) { p.Codes[0].Meaning = " " })}}, "meaning"},
		{"bad category", Config{Providers: []Provider{mutate(func(p *Provider) { p.Codes[0].Category = "SBL" })}}, "category"},
		{"inverted range", Config{Providers: []Provider{mutate(func(p *Provider) { p.Codes[0].Last = netip.MustParseAddr("127.0.0.1") })}}, "range end"},
		{"shadowed code", Config{Providers: []Provider{mutate(func(p *Provider) {
			p.Codes[0].Last = netip.MustParseAddr("127.0.0.9")
			p.Codes = append(p.Codes, Code{Addr: netip.MustParseAddr("127.0.0.4"), Category: "other", Meaning: "Never matched."})
		})}}, "never matched"},
		{"IPv6 test entry that is IPv4", Config{Providers: []Provider{mutate(func(p *Provider) { p.Tests.ListedIPv6 = netip.MustParseAddr("127.0.0.2") })}}, "IPv6 entries"},
		{"same IPv4 test entries", Config{Providers: []Provider{mutate(func(p *Provider) { p.Tests.UnlistedIPv4 = netip.MustParseAddr("127.0.0.2") })}}, "IPv4 entries"},
		{"bad domain test entry", Config{Providers: []Provider{mutate(func(p *Provider) { p.Tests.ListedDomain = "a b" })}}, "not a DNS name"},
		{"http remediation", Config{Providers: []Provider{mutate(func(p *Provider) { p.Remediation = "http://lookup.example/{target}" })}}, "https"},
		{"bad nameserver", Config{Providers: []Provider{valid}, Resolver: Nameservers{"dns.example"}}, "not an IP address"},
		{"empty nameservers", Config{Providers: []Provider{valid}, Resolver: Nameservers{}}, "empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.cfg.Resolver == nil {
				tc.cfg.Resolver = newFake()
			}
			_, err := New(tc.cfg)
			if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want ErrInvalidConfig mentioning %q", err, tc.want)
			}
		})
	}
	for _, p := range []Provider{SpamhausZEN(), SpamhausZENDQS("abcdefghijklmnopqrstuvwxyz"), SpamhausDBL(), SpamhausDBLDQS("abcdefghijklmnopqrstuvwxyz"), SpamCop(), SURBL(), PSBL(), Mailspike(), NordSpam(), NordSpamDBL(), SpamEatingMonkey(), SpamEatingMonkeyIPv6()} {
		if _, err := New(Config{Providers: []Provider{p}, Resolver: newFake()}); err != nil {
			t.Errorf("%s: %v", p.Name, err)
		}
	}
}

func TestNewCopiesProviders(t *testing.T) {
	ps := []Provider{SpamCop()}
	f := healthy(t, ps...)
	f.listed("10.2.0.192.bl.spamcop.net.", "127.0.0.2")
	c := newChecker(t, f, ps...)
	ps[0].Codes[0].Category = "changed"
	ps[0].Zone = "changed.example"
	report, err := c.CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	if res := report.Results[0]; res.Zone != "bl.spamcop.net" || !slices.Equal(res.Categories(), []string{"spam"}) {
		t.Errorf("the Checker saw a later change: %s %v", res.Zone, res.Categories())
	}
}

func TestSystemNameservers(t *testing.T) {
	conf := []byte("# comment\nsearch example.com\nnameserver 192.0.2.53\nnameserver fe80::1%en0\nnameserver not-an-ip\nnameserver 2001:db8::53\nnameserver 192.0.2.54\noptions ndots:5\n")
	got := parseResolvConf(conf)
	want := Nameservers{"192.0.2.53:53", "[fe80::1%en0]:53", "[2001:db8::53]:53"}
	if !slices.Equal(got, want) {
		t.Errorf("parseResolvConf = %v, want %v", got, want)
	}
	if _, err := systemNameservers(t.TempDir() + "/missing"); err == nil || !strings.Contains(err.Error(), "Config.Resolver") {
		t.Errorf("missing file: %v", err)
	}
}

func TestSURBLBitmask(t *testing.T) {
	f := healthy(t, SURBL())
	for name, a := range map[string]string{
		"phish.example.net":   "127.0.0.8",
		"both.example.net":    "127.0.0.80",
		"all.example.net":     "127.0.0.254",
		"old.example.net":     "127.0.0.126",
		"middle.example.net":  "127.1.2.8",
		"bit2.example.net":    "127.0.0.2",
		"blocked.example.net": "127.0.0.1",
	} {
		f.listed(name+".multi.surbl.org.", a)
	}
	c := newChecker(t, f, SURBL())
	cases := []struct {
		name, status string
		categories   []string
		undocumented bool
	}{
		{"phish.example.net", "listed", []string{"ph"}, false},
		{"both.example.net", "listed", []string{"mw", "abuse"}, false},
		{"all.example.net", "listed", []string{"dm", "ph", "mw", "ct", "abuse", "cr"}, true},
		{"old.example.net", "listed", []string{"dm", "ph", "mw", "ct", "abuse"}, true},
		{"middle.example.net", "listed", []string{"ph"}, false},
		{"bit2.example.net", "unknown undocumented_code", nil, true},
		{"blocked.example.net", "error access_denied", nil, false},
		{"clean.example.net", "not_listed", nil, false},
	}
	for _, tc := range cases {
		r, err := c.CheckDomain(context.Background(), tc.name)
		if err != nil {
			t.Fatal(err)
		}
		res := r.Results[0]
		got := string(res.Status)
		if res.Reason != "" {
			got += " " + string(res.Reason)
		}
		if got != tc.status || !slices.Equal(res.Categories(), tc.categories) {
			t.Errorf("%s: %s %v, want %s %v", tc.name, got, res.Categories(), tc.status, tc.categories)
		}
		hasUndocumented := slices.ContainsFunc(res.Answers, func(a Answer) bool { return a.Kind() == "undocumented" })
		if hasUndocumented != tc.undocumented {
			t.Errorf("%s: undocumented entry %v, want %v (%+v)", tc.name, hasUndocumented, tc.undocumented, res.Answers)
		}
		if res.Status == StatusNotListed && res.Test.Name != "test.surbl.org.multi.surbl.org." {
			t.Errorf("%s: test entry %s", tc.name, res.Test.Name)
		}
		if res.Status == StatusListed && res.Test.Name != "invalid.multi.surbl.org." {
			t.Errorf("%s: test entry %s", tc.name, res.Test.Name)
		}
	}
	r, err := c.CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	if res := r.Results[0]; res.Status != StatusUnsupported || len(f.sent()) == 0 {
		t.Errorf("IP check: %s", res.Status)
	}
}

func TestBitmaskValidation(t *testing.T) {
	base := Provider{Name: "bits", Zone: "bits.example", Domains: true, Bitmask: true,
		Codes: []Code{{Addr: netip.MustParseAddr("127.0.0.2"), Category: "a", Meaning: "A."}}}
	cases := map[string]func(p *Provider){
		"two bits in one code": func(p *Provider) { p.Codes[0].Addr = netip.MustParseAddr("127.0.0.6") },
		"no bit":               func(p *Provider) { p.Codes[0].Addr = netip.MustParseAddr("127.0.0.0") },
		"a range":              func(p *Provider) { p.Codes[0].Last = netip.MustParseAddr("127.0.0.4") },
		"the same bit twice": func(p *Provider) {
			p.Codes = append(p.Codes, Code{Addr: netip.MustParseAddr("127.1.0.2"), Category: "b", Meaning: "B."})
		},
	}
	for name, mutate := range cases {
		p := base
		p.Codes = slices.Clone(base.Codes)
		mutate(&p)
		if _, err := New(Config{Providers: []Provider{p}, Resolver: newFake()}); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	ok := base
	ok.Codes = append(slices.Clone(base.Codes),
		Code{Addr: netip.MustParseAddr("127.0.0.255"), Error: ReasonAccessDenied, Meaning: "Refused."},
		Code{Addr: netip.MustParseAddr("127.0.0.4"), Category: "b", Meaning: "B."})
	if _, err := New(Config{Providers: []Provider{ok}, Resolver: newFake()}); err != nil {
		t.Errorf("valid bitmask provider: %v", err)
	}
}

func TestPSBLAndMailspike(t *testing.T) {
	ps := []Provider{PSBL(), Mailspike()}
	f := healthy(t, ps...)
	f.listed("10.2.0.192.psbl.surriel.com.", "127.0.0.2")
	f.listed("10.2.0.192.bl.mailspike.net.", "127.0.0.11")
	f.listed("11.2.0.192.bl.mailspike.net.", "127.0.0.15")
	f.listed("12.2.0.192.bl.mailspike.net.", "127.0.0.13", "127.0.0.2")
	c := newChecker(t, f, ps...)
	cases := map[string][2]string{
		"192.0.2.10": {"listed spamtrap", "listed l4"},
		"192.0.2.11": {"not_listed ", "unknown undocumented_code"},
		"192.0.2.12": {"not_listed ", "listed spam_wave"},
	}
	for addr, want := range cases {
		r, err := c.CheckIP(context.Background(), netip.MustParseAddr(addr))
		if err != nil {
			t.Fatal(err)
		}
		for i, res := range r.Results {
			got := string(res.Status) + " "
			if res.Status == StatusListed {
				got += strings.Join(res.Categories(), ",")
			} else {
				got += string(res.Reason)
			}
			if got != want[i] {
				t.Errorf("%s %s: %q, want %q", addr, res.Provider, got, want[i])
			}
		}
	}
	r, err := c.CheckIP(context.Background(), netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, res := range r.Results {
		if res.Status != StatusUnsupported {
			t.Errorf("%s IPv6: %s", res.Provider, res.Status)
		}
	}
	if got := r.Results[0].Remediation; got != "" {
		t.Errorf("remediation on an unsupported result: %q", got)
	}
	r, _ = c.CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if got := r.Results[0].Remediation; got != "https://psbl.org/listing?ip=192.0.2.10" {
		t.Errorf("PSBL remediation %q", got)
	}
}

func TestNordSpamAndSpamEatingMonkey(t *testing.T) {
	ps := []Provider{NordSpam(), NordSpamDBL(), SpamEatingMonkey(), SpamEatingMonkeyIPv6()}
	f := healthy(t, ps...)
	f.listed("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.bl.nordspam.com.", "127.0.0.2")
	f.listed("10.2.0.192.bl.spameatingmonkey.net.", "127.0.0.2")
	f.listed("spam.example.net.dbl.nordspam.com.", "127.0.0.2")
	c := newChecker(t, f, ps...)
	statuses := func(r *Report) []Status {
		var out []Status
		for _, res := range r.Results {
			out = append(out, res.Status)
		}
		return out
	}
	r, _ := c.CheckIP(context.Background(), netip.MustParseAddr("2001:db8::1"))
	if got := statuses(r); !slices.Equal(got, []Status{StatusListed, StatusUnsupported, StatusUnsupported, StatusNotListed}) {
		t.Errorf("IPv6: %v", got)
	}
	if got := r.Results[3].Test.Name; got != "2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.bl.ipv6.spameatingmonkey.net." {
		t.Errorf("SEM IPv6 test entry %s", got)
	}
	r, _ = c.CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if got := statuses(r); !slices.Equal(got, []Status{StatusNotListed, StatusUnsupported, StatusListed, StatusUnsupported}) {
		t.Errorf("IPv4: %v", got)
	}
	r, _ = c.CheckDomain(context.Background(), "spam.example.net")
	if got := r.Results[1]; got.Status != StatusListed || got.Test.Name != "invalid.dbl.nordspam.com." {
		t.Errorf("NordSpam DBL: %s, test %v", got.Status, got.Test)
	}
}
