package reputation

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type request struct {
	msg  dnsmessage.Message
	tcp  bool
	edns bool
}

type testServer struct {
	addr    string
	handle  func(r request) [][]byte
	mu      sync.Mutex
	queries []request
}

func startServer(t *testing.T, handle func(r request) [][]byte) *testServer {
	t.Helper()
	var udp net.PacketConn
	var tcp net.Listener
	for range 20 {
		u, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", u.LocalAddr().String())
		if err != nil {
			u.Close()
			continue
		}
		udp, tcp = u, l
		break
	}
	if udp == nil {
		t.Fatal("no free UDP and TCP port pair")
	}
	s := &testServer{addr: udp.LocalAddr().String(), handle: handle}
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	go s.serveUDP(udp)
	go s.serveTCP(tcp)
	return s
}

func (s *testServer) record(raw []byte, tcp bool) (request, bool) {
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil {
		return request{}, false
	}
	r := request{msg: m, tcp: tcp}
	for _, a := range m.Additionals {
		if a.Header.Type == dnsmessage.TypeOPT {
			r.edns = true
		}
	}
	s.mu.Lock()
	s.queries = append(s.queries, r)
	s.mu.Unlock()
	return r, true
}

func (s *testServer) seen() []request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.queries)
}

func (s *testServer) serveUDP(c net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		r, ok := s.record(buf[:n], false)
		if !ok {
			continue
		}
		for _, p := range s.handle(r) {
			_, _ = c.WriteTo(p, from)
		}
	}
}

func (s *testServer) serveTCP(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			var size [2]byte
			if _, err := io.ReadFull(c, size[:]); err != nil {
				return
			}
			raw := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(c, raw); err != nil {
				return
			}
			r, ok := s.record(raw, true)
			if !ok {
				return
			}
			for _, p := range s.handle(r) {
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...))
			}
		}()
	}
}

func name(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

func aRR(owner, addr string, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name(owner), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   &dnsmessage.AResource{A: netip.MustParseAddr(addr).As4()},
	}
}

func cnameRR(owner, target string) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name(owner), Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 300},
		Body:   &dnsmessage.CNAMEResource{CNAME: name(target)},
	}
}

func soaRR(zone string, ttl, minTTL uint32) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name(zone), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   &dnsmessage.SOAResource{NS: name("ns." + zone), MBox: name("hostmaster." + zone), Serial: 1, Refresh: 60, Retry: 60, Expire: 600, MinTTL: minTTL},
	}
}

func optRR(extendedRCode uint8, edes ...ExtendedError) dnsmessage.Resource {
	var opts []dnsmessage.Option
	for _, e := range edes {
		opts = append(opts, dnsmessage.Option{Code: 15, Data: append(binary.BigEndian.AppendUint16(nil, e.Code), e.Text...)})
	}
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name("."), Type: dnsmessage.TypeOPT, Class: 1232, TTL: uint32(extendedRCode) << 24},
		Body:   &dnsmessage.OPTResource{Options: opts},
	}
}

type replyOpts struct {
	rcode      dnsmessage.RCode
	truncated  bool
	answers    []dnsmessage.Resource
	authority  []dnsmessage.Resource
	additional []dnsmessage.Resource
	id         *uint16
	question   *dnsmessage.Question
}

func reply(r request, o replyOpts) []byte {
	h := r.msg.Header
	h.Response, h.RecursionAvailable, h.RCode, h.Truncated = true, true, o.rcode, o.truncated
	if o.id != nil {
		h.ID = *o.id
	}
	qs := r.msg.Questions
	if o.question != nil {
		qs = []dnsmessage.Question{*o.question}
	}
	m := dnsmessage.Message{Header: h, Questions: qs, Answers: o.answers, Authorities: o.authority, Additionals: o.additional}
	b, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return b
}

func qname(r request) string { return r.msg.Questions[0].Name.String() }

func lookup(t *testing.T, ns Nameservers, n string, timeout time.Duration) (*Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return ns.LookupA(ctx, n)
}

const testName = "2.0.0.127.list.example."

func TestNameserversResponses(t *testing.T) {
	cases := []struct {
		name   string
		handle func(r request) [][]byte
		check  func(t *testing.T, resp *Response)
	}{
		{"two A records keep their order and the smallest TTL", func(r request) [][]byte {
			return [][]byte{reply(r, replyOpts{answers: []dnsmessage.Resource{aRR(qname(r), "127.0.0.10", 300), aRR(qname(r), "127.0.0.2", 60)}})}
		}, func(t *testing.T, resp *Response) {
			if resp.RCode != RCodeNoError || !slices.Equal(resp.Addrs, addrs("127.0.0.10", "127.0.0.2")) || resp.TTL != time.Minute {
				t.Errorf("%+v", resp)
			}
		}},
		{"NXDOMAIN with SOA gives the negative TTL", func(r request) [][]byte {
			return [][]byte{reply(r, replyOpts{rcode: dnsmessage.RCodeNameError, authority: []dnsmessage.Resource{soaRR("list.example.", 600, 10)}})}
		}, func(t *testing.T, resp *Response) {
			if resp.RCode != RCodeNXDomain || resp.SOA != "list.example." || resp.TTL != 10*time.Second || len(resp.Addrs) != 0 {
				t.Errorf("%+v", resp)
			}
		}},
		{"NODATA keeps NOERROR", func(r request) [][]byte {
			return [][]byte{reply(r, replyOpts{authority: []dnsmessage.Resource{soaRR("list.example.", 30, 300)}})}
		}, func(t *testing.T, resp *Response) {
			if resp.RCode != RCodeNoError || resp.SOA != "list.example." || resp.TTL != 30*time.Second {
				t.Errorf("%+v", resp)
			}
		}},
		{"SERVFAIL with Extended DNS Errors", func(r request) [][]byte {
			return [][]byte{reply(r, replyOpts{rcode: dnsmessage.RCodeServerFailure, additional: []dnsmessage.Resource{optRR(0, ExtendedError{22, "upstream unreachable"}, ExtendedError{23, ""})}})}
		}, func(t *testing.T, resp *Response) {
			want := []ExtendedError{{22, "upstream unreachable"}, {23, ""}}
			if resp.RCode != RCodeServFail || !slices.Equal(resp.ExtendedErrors, want) {
				t.Errorf("%+v", resp)
			}
		}},
		{"REFUSED", func(r request) [][]byte {
			return [][]byte{reply(r, replyOpts{rcode: dnsmessage.RCodeRefused})}
		}, func(t *testing.T, resp *Response) {
			if resp.RCode != RCodeRefused || resp.RCode.String() != "REFUSED" {
				t.Errorf("%+v", resp)
			}
		}},
		{"extended RCODE from the OPT record", func(r request) [][]byte {
			return [][]byte{reply(r, replyOpts{additional: []dnsmessage.Resource{optRR(1)}})}
		}, func(t *testing.T, resp *Response) {
			if resp.RCode != 16 || resp.RCode.String() != "BADVERS" {
				t.Errorf("rcode %v", resp.RCode)
			}
		}},
		{"truncated UDP reply is repeated over TCP", func(r request) [][]byte {
			if !r.tcp {
				return [][]byte{reply(r, replyOpts{truncated: true})}
			}
			return [][]byte{reply(r, replyOpts{answers: []dnsmessage.Resource{aRR(qname(r), "127.0.0.2", 60)}})}
		}, func(t *testing.T, resp *Response) {
			if !slices.Equal(resp.Addrs, addrs("127.0.0.2")) {
				t.Errorf("%+v", resp)
			}
		}},
		{"packets with the wrong ID, the wrong question or garbage are ignored", func(r request) [][]byte {
			wrongID := r.msg.Header.ID + 1
			other := dnsmessage.Question{Name: name("1.0.0.127.list.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
			return [][]byte{
				reply(r, replyOpts{id: &wrongID, answers: []dnsmessage.Resource{aRR(qname(r), "127.0.0.99", 60)}}),
				reply(r, replyOpts{question: &other, answers: []dnsmessage.Resource{aRR("1.0.0.127.list.example.", "127.0.0.98", 60)}}),
				[]byte("not a dns message"),
				reply(r, replyOpts{answers: []dnsmessage.Resource{aRR(qname(r), "127.0.0.2", 60)}}),
			}
		}, func(t *testing.T, resp *Response) {
			if !slices.Equal(resp.Addrs, addrs("127.0.0.2")) {
				t.Errorf("%+v", resp)
			}
		}},
		{"FORMERR is returned as the response", func(r request) [][]byte {
			return [][]byte{reply(r, replyOpts{rcode: dnsmessage.RCodeFormatError})}
		}, func(t *testing.T, resp *Response) {
			if resp.RCode != RCodeFormErr {
				t.Errorf("%+v", resp)
			}
		}},
		{"a CNAME chain is followed and reported", func(r request) [][]byte {
			return [][]byte{reply(r, replyOpts{answers: []dnsmessage.Resource{
				cnameRR(qname(r), "a.list.example."), cnameRR("a.list.example.", "b.list.example."), aRR("b.list.example.", "127.0.0.2", 60),
				aRR("unrelated.example.", "127.0.0.3", 60),
			}})}
		}, func(t *testing.T, resp *Response) {
			if !slices.Equal(resp.CNAMEs, []string{"a.list.example.", "b.list.example."}) || !slices.Equal(resp.Addrs, addrs("127.0.0.2")) {
				t.Errorf("%+v", resp)
			}
		}},
		{"names are compared without case", func(r request) [][]byte {
			return [][]byte{reply(r, replyOpts{answers: []dnsmessage.Resource{aRR("2.0.0.127.LIST.example.", "127.0.0.2", 60)}})}
		}, func(t *testing.T, resp *Response) {
			if !slices.Equal(resp.Addrs, addrs("127.0.0.2")) {
				t.Errorf("%+v", resp)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := startServer(t, tc.handle)
			resp, err := lookup(t, Nameservers{s.addr}, testName, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Server != s.addr {
				t.Errorf("server %q, want %q", resp.Server, s.addr)
			}
			tc.check(t, resp)
		})
	}
}

func TestNameserversQuery(t *testing.T) {
	s := startServer(t, func(r request) [][]byte {
		return [][]byte{reply(r, replyOpts{rcode: dnsmessage.RCodeNameError})}
	})
	for range 2 {
		if _, err := lookup(t, Nameservers{s.addr}, testName, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	q := s.seen()
	if len(q) != 2 {
		t.Fatalf("%d queries, want one per lookup", len(q))
	}
	for _, r := range q {
		h := r.msg.Header
		if !h.RecursionDesired || h.Response || len(r.msg.Questions) != 1 || !r.edns || r.tcp {
			t.Errorf("query %+v", r.msg)
		}
		if got := r.msg.Questions[0]; got.Name.String() != testName || got.Type != dnsmessage.TypeA || got.Class != dnsmessage.ClassINET {
			t.Errorf("question %+v", got)
		}
		for _, a := range r.msg.Additionals {
			if a.Header.Type == dnsmessage.TypeOPT && a.Header.Class != ednsPayload {
				t.Errorf("EDNS0 payload %d", a.Header.Class)
			}
		}
	}
	if q[0].msg.Header.ID == q[1].msg.Header.ID {
		t.Log("two lookups drew the same ID; expected about once in 65536 runs")
	}
}

func TestNameserversMalformed(t *testing.T) {
	cases := map[string]func(r request) [][]byte{
		"A record cut short": func(r request) [][]byte {
			b := reply(r, replyOpts{answers: []dnsmessage.Resource{aRR(qname(r), "127.0.0.2", 60), aRR(qname(r), "127.0.0.4", 60)}})
			return [][]byte{b[:len(b)-3]}
		},
		"CNAME loop": func(r request) [][]byte {
			return [][]byte{reply(r, replyOpts{answers: []dnsmessage.Resource{cnameRR(qname(r), "a.list.example."), cnameRR("a.list.example.", qname(r))}})}
		},
		"TCP reply with another question": func(r request) [][]byte {
			if !r.tcp {
				return [][]byte{reply(r, replyOpts{truncated: true})}
			}
			other := dnsmessage.Question{Name: name("other.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
			return [][]byte{reply(r, replyOpts{question: &other})}
		},
		"records only for another name": func(r request) [][]byte {
			return [][]byte{reply(r, replyOpts{answers: []dnsmessage.Resource{aRR("1.0.0.127.list.example.", "127.0.0.2", 60)}})}
		},
		"SOA owner with control bytes": func(r request) [][]byte {
			return [][]byte{reply(r, replyOpts{rcode: dnsmessage.RCodeNameError, authority: []dnsmessage.Resource{soaRR("\x1b[31m.list.example.", 60, 10)}})}
		},
		"Extended DNS Error shorter than its code": func(r request) [][]byte {
			opt := optRR(0)
			opt.Body = &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 15, Data: []byte{0}}}}
			return [][]byte{reply(r, replyOpts{additional: []dnsmessage.Resource{opt}})}
		},
	}
	for label, handle := range cases {
		t.Run(label, func(t *testing.T) {
			s := startServer(t, handle)
			resp, err := lookup(t, Nameservers{s.addr}, testName, time.Second)
			if !errors.Is(err, ErrMalformedResponse) {
				t.Fatalf("resp %+v, err %v, want ErrMalformedResponse", resp, err)
			}
		})
	}
}

func silentServer(t *testing.T) string {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := c.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	return c.LocalAddr().String()
}

func udpOnlyServer(t *testing.T, handle func(r request) [][]byte) (*testServer, string) {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	s := &testServer{addr: c.LocalAddr().String(), handle: handle}
	go s.serveUDP(c)
	return s, s.addr
}

func TestNameserversNoRepeatAfterAResponse(t *testing.T) {
	formerr := startServer(t, func(r request) [][]byte {
		return [][]byte{reply(r, replyOpts{rcode: dnsmessage.RCodeFormatError})}
	})
	if _, err := lookup(t, Nameservers{formerr.addr}, testName, time.Second); err != nil {
		t.Fatal(err)
	}
	if n := len(formerr.seen()); n != 1 {
		t.Errorf("FORMERR: %d queries, want 1", n)
	}

	truncating, addr := udpOnlyServer(t, func(r request) [][]byte {
		return [][]byte{reply(r, replyOpts{truncated: true})}
	})
	_, err := lookup(t, Nameservers{addr}, testName, time.Second)
	if err == nil || !strings.Contains(err.Error(), "TCP retry failed") {
		t.Fatalf("err = %v", err)
	}
	if n := len(truncating.seen()); n != 1 {
		t.Errorf("truncated reply then TCP failure: %d UDP queries, want 1", n)
	}
}

func TestNameserversFailover(t *testing.T) {
	quiet := silentServer(t)
	s := startServer(t, func(r request) [][]byte {
		return [][]byte{reply(r, replyOpts{answers: []dnsmessage.Resource{aRR(qname(r), "127.0.0.2", 60)}})}
	})
	start := time.Now()
	resp, err := lookup(t, Nameservers{quiet, s.addr}, testName, 800*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Server != s.addr {
		t.Errorf("answered by %s", resp.Server)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("failover took %v; the first attempt should get a quarter of the time", d)
	}
}

func TestNameserversTimeoutAndCancel(t *testing.T) {
	quiet := silentServer(t)
	start := time.Now()
	_, err := lookup(t, Nameservers{quiet}, testName, 200*time.Millisecond)
	var ne net.Error
	if err == nil || !(errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("err = %v, want a timeout", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v, the deadline was 200ms", d)
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start = time.Now()
	_, err = Nameservers{quiet}.LookupA(ctx, testName)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("cancel took effect after %v", d)
	}
}

func TestNameserversInput(t *testing.T) {
	ctx := context.Background()
	if _, err := (Nameservers{"127.0.0.1"}).LookupA(ctx, "2.0.0.127.list.example"); err == nil {
		t.Error("unrooted name accepted")
	}
	if _, err := (Nameservers{"127.0.0.1"}).LookupA(ctx, "a..b."); err == nil {
		t.Error("invalid name accepted")
	}
	for _, s := range []string{"localhost", "127.0.0.1:0", "[::1]", "1.2.3.4:x"} {
		if _, err := (Nameservers{s}).addrs(); err == nil {
			t.Errorf("nameserver %q accepted", s)
		}
	}
	got, err := Nameservers{"127.0.0.1", "[::1]:5353", "::1"}.addrs()
	if err != nil || !slices.Equal(got, []string{"127.0.0.1:53", "[::1]:5353", "[::1]:53"}) {
		t.Errorf("addrs %v, %v", got, err)
	}
}

func FuzzParseResponse(f *testing.F) {
	q := dnsmessage.Question{Name: name(testName), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	seed := request{msg: dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{q}}}
	f.Add(reply(seed, replyOpts{answers: []dnsmessage.Resource{aRR(testName, "127.0.0.2", 60)}}))
	f.Add(reply(seed, replyOpts{rcode: dnsmessage.RCodeNameError, authority: []dnsmessage.Resource{soaRR("list.example.", 60, 10)}, additional: []dnsmessage.Resource{optRR(0, ExtendedError{15, "blocked"})}}))
	f.Add(reply(seed, replyOpts{answers: []dnsmessage.Resource{cnameRR(testName, "a.list.example."), aRR("a.list.example.", "127.0.0.4", 30)}}))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) < 2 {
			return
		}
		resp, err := parseResponse(raw, binary.BigEndian.Uint16(raw), q, "fuzz")
		if err != nil {
			if !errors.Is(err, ErrMalformedResponse) {
				t.Fatalf("error %v does not wrap ErrMalformedResponse", err)
			}
			return
		}
		for _, a := range resp.Addrs {
			if !a.Is4() {
				t.Fatalf("A record %v is not IPv4", a)
			}
		}
		if resp.TTL < 0 || len(resp.CNAMEs) > maxCNAMEChain {
			t.Fatalf("%+v", resp)
		}
	})
}
