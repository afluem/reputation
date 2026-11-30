package reputation

import (
	"context"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func BenchmarkCheckIP(b *testing.B) {
	ps := []Provider{SpamhausZEN(), SpamhausDBL(), SpamCop()}
	f := healthy(b, ps...)
	f.listed(zenQuery, "127.0.0.2", "127.0.0.4")
	c := newChecker(b, f, ps...)
	addr := netip.MustParseAddr("192.0.2.10")
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		f.mu.Lock()
		f.queries = f.queries[:0]
		f.mu.Unlock()
		if _, err := c.CheckIP(ctx, addr); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNormalizeDomain(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := normalizeDomain("Mail.Bücher.Example."); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseResponse(b *testing.B) {
	q := dnsmessage.Question{Name: name(testName), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	r := request{msg: dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{q}}}
	raw := reply(r, replyOpts{
		answers:    []dnsmessage.Resource{aRR(testName, "127.0.0.2", 60), aRR(testName, "127.0.0.4", 60), aRR(testName, "127.0.0.10", 60)},
		additional: []dnsmessage.Resource{optRR(0)},
	})
	b.ReportAllocs()
	for b.Loop() {
		if _, err := parseResponse(raw, 7, q, "bench"); err != nil {
			b.Fatal(err)
		}
	}
}
