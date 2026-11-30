package reputation

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeReply struct {
	resp  *Response
	err   error
	wait  bool
	delay time.Duration
}

type fakeResolver struct {
	mu       sync.Mutex
	zones    []string
	answers  map[string]fakeReply
	queries  []string
	inflight int
	peak     int
}

func newFake() *fakeResolver { return &fakeResolver{answers: map[string]fakeReply{}} }

func (f *fakeResolver) set(name string, r fakeReply) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[strings.ToLower(name)] = r
}

func (f *fakeResolver) listed(name string, addrs ...string) {
	resp := &Response{Server: "192.0.2.53:53", RCode: RCodeNoError, TTL: time.Minute}
	for _, a := range addrs {
		resp.Addrs = append(resp.Addrs, netip.MustParseAddr(a))
	}
	f.set(name, fakeReply{resp: resp})
}

func (f *fakeResolver) reply(name string, resp *Response) { f.set(name, fakeReply{resp: resp}) }

func (f *fakeResolver) LookupA(ctx context.Context, name string) (*Response, error) {
	f.mu.Lock()
	f.queries = append(f.queries, name)
	r, ok := f.answers[strings.ToLower(name)]
	f.inflight++
	f.peak = max(f.peak, f.inflight)
	zone := ""
	for _, z := range f.zones {
		if strings.HasSuffix(name, "."+z+".") && len(z) > len(zone) {
			zone = z
		}
	}
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.inflight--
		f.mu.Unlock()
	}()
	if r.wait {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if r.delay > 0 {
		select {
		case <-time.After(r.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if ok {
		return r.resp, r.err
	}
	return &Response{Server: "192.0.2.53:53", RCode: RCodeNXDomain, SOA: zone + ".", TTL: 10 * time.Second}, nil
}

func (f *fakeResolver) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.queries...)
}

func healthy(t testing.TB, ps ...Provider) *fakeResolver {
	t.Helper()
	f := newFake()
	for _, p := range ps {
		c, err := compileProvider(p)
		if err != nil {
			t.Fatal(err)
		}
		f.zones = append(f.zones, c.zone)
		var code string
		for _, k := range c.Codes {
			if k.Category != "" {
				code = k.Addr.String()
				break
			}
		}
		for _, typ := range []TargetType{TargetIPv4, TargetIPv6, TargetDomain} {
			if c.supports(typ) {
				sent, _ := c.query(c.testEntry(typ, true))
				f.listed(sent, code)
			}
		}
	}
	return f
}

func newChecker(t testing.TB, r Resolver, ps ...Provider) *Checker {
	t.Helper()
	c, err := New(Config{Providers: ps, Resolver: r})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
