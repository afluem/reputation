package reputation

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ErrMalformedResponse is returned, wrapped, by a Resolver when a reply
// arrived but could not be parsed or does not answer the question that was
// sent. A Checker reports it as ReasonMalformed.
var ErrMalformedResponse = errors.New("reputation: malformed DNS response")

// Resolver sends one DNS query and returns the response.
//
// LookupA asks for the A records of name, a fully qualified name with a
// trailing dot, and returns whatever the server answered, including
// NXDOMAIN, SERVFAIL and REFUSED, as a Response. It returns an error only
// when no usable response arrived: the context ended, no server answered,
// the network failed, or the reply was malformed (wrap
// ErrMalformedResponse). It must not apply a search list, must not send the
// query again after receiving a response, must return promptly when ctx is
// done, and must be safe for concurrent use. Response.Server should name
// the server that answered: a Checker reports an answer as unverified when
// the test entry that confirms it names a different server. With
// Nameservers, the Checker sends the test entry to the server that
// answered.
//
// Nameservers is the implementation the package provides. Tests and
// custom transports, such as DNS over TLS to your own resolver, can supply
// their own.
type Resolver interface {
	LookupA(ctx context.Context, name string) (*Response, error)
}

// Response is the part of a DNS response that a blocklist lookup depends
// on, kept as evidence.
type Response struct {
	// Server is the address of the server that answered, such as
	// "127.0.0.1:53".
	Server string

	// RCode is the response code, including the EDNS extended bits.
	RCode RCode

	// Addrs are the A records for the queried name, after following any
	// CNAMEs in the answer section, in the order the server sent them.
	Addrs []netip.Addr

	// CNAMEs are the targets of the CNAME chain followed from the queried
	// name, in order. It is empty for almost every blocklist answer.
	CNAMEs []string

	// SOA is the owner name of the SOA record in the authority section,
	// with a trailing dot, or empty when there is none. In a negative
	// answer it names the zone that denied the name (RFC 2308 section 3).
	SOA string

	// TTL is how long the answer may be cached: the smallest TTL of the A
	// and CNAME records, or for a negative answer the smaller of the SOA
	// record's TTL and its MINIMUM field (RFC 2308 section 5).
	TTL time.Duration

	// ExtendedErrors are the Extended DNS Errors (RFC 8914) the server
	// attached. They are unauthenticated annotations; their text is kept
	// as sent.
	ExtendedErrors []ExtendedError
}

// RCode is a DNS response code (RFC 1035 section 4.1.1, RFC 6895).
type RCode uint16

// Response codes used in blocklist lookups. Any other value is possible
// and is reported as ReasonRCode.
const (
	RCodeNoError  RCode = 0 // NOERROR
	RCodeFormErr  RCode = 1 // FORMERR
	RCodeServFail RCode = 2 // SERVFAIL
	RCodeNXDomain RCode = 3 // NXDOMAIN
	RCodeNotImp   RCode = 4 // NOTIMP
	RCodeRefused  RCode = 5 // REFUSED
)

var rcodeNames = map[RCode]string{
	0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP",
	5: "REFUSED", 6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH",
	10: "NOTZONE", 16: "BADVERS",
}

// String returns the mnemonic, such as "NXDOMAIN", or "RCODE" and the
// number for a code without one.
func (c RCode) String() string {
	if s, ok := rcodeNames[c]; ok {
		return s
	}
	return "RCODE" + strconv.Itoa(int(c))
}

// MarshalText returns the mnemonic.
func (c RCode) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// ExtendedError is one Extended DNS Error option (RFC 8914).
type ExtendedError struct {
	Code uint16 // the INFO-CODE, such as 15 for Blocked
	Text string // EXTRA-TEXT, for humans, as sent
}

var edeNames = []string{
	"Other", "Unsupported DNSKEY Algorithm", "Unsupported DS Digest Type",
	"Stale Answer", "Forged Answer", "DNSSEC Indeterminate", "DNSSEC Bogus",
	"Signature Expired", "Signature Not Yet Valid", "DNSKEY Missing",
	"RRSIGs Missing", "No Zone Key Bit Set", "NSEC Missing", "Cached Error",
	"Not Ready", "Blocked", "Censored", "Filtered", "Prohibited",
	"Stale NXDOMAIN Answer", "Not Authoritative", "Not Supported",
	"No Reachable Authority", "Network Error", "Invalid Data",
}

// Name returns the RFC 8914 name of the code, such as "Blocked", or empty
// for a code that RFC 8914 does not define.
func (e ExtendedError) Name() string {
	if int(e.Code) < len(edeNames) {
		return edeNames[e.Code]
	}
	return ""
}

// String returns the code and its name, such as "EDE 15 (Blocked)". The
// text is left out because it comes from the network.
func (e ExtendedError) String() string {
	if n := e.Name(); n != "" {
		return fmt.Sprintf("EDE %d (%s)", e.Code, n)
	}
	return fmt.Sprintf("EDE %d", e.Code)
}

// Nameservers is a Resolver that sends queries to recursive resolvers,
// given as IP addresses with an optional port ("127.0.0.1",
// "[::1]:5353"). Port 53 is the default. Host names are not accepted,
// because resolving them would need DNS.
//
// Each lookup sends a query with a random ID from a new socket over UDP,
// with EDNS0 and a 1232-byte payload size, and repeats it once over TCP when
// the reply is truncated. Replies with the wrong ID or question are
// ignored. When no server answers, the query goes to the next server, for
// two rounds over the list, each attempt getting an equal share of the time
// left before the context's deadline (5 s when it has none), so one name is
// sent at most twice per server. Any reply, including SERVFAIL, REFUSED and
// FORMERR, ends the lookup, and so does a failed TCP retry.
type Nameservers []string

const (
	ednsPayload    = 1232
	udpBufferSize  = 4096
	queryRounds    = 2
	maxCNAMEChain  = 8
	maxNameservers = 3
)

// LookupA implements Resolver.
func (n Nameservers) LookupA(ctx context.Context, name string) (*Response, error) {
	if !strings.HasSuffix(name, ".") {
		return nil, fmt.Errorf("reputation: %q is not fully qualified; add the trailing dot", name)
	}
	qname, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, fmt.Errorf("reputation: %q is not a valid query name: %v", name, err)
	}
	servers, err := n.addrs()
	if err != nil {
		return nil, err
	}
	q := dnsmessage.Question{Name: qname, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(DefaultTimeout)
	}
	attempts := queryRounds * len(servers)
	var lastErr error
	for i := 0; i < attempts; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		share := time.Until(deadline) / time.Duration(attempts-i)
		actx, cancel := context.WithTimeout(ctx, share)
		resp, err := exchange(actx, servers[i%len(servers)], q)
		cancel()
		if err == nil {
			return resp, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var final *finalError
		if errors.Is(err, ErrMalformedResponse) || errors.As(err, &final) {
			return nil, err
		}
		lastErr = err
	}
	return nil, fmt.Errorf("no response from %s after %d attempts: %w", strings.Join(servers, ", "), attempts, lastErr)
}

func (n Nameservers) addrs() ([]string, error) {
	if len(n) == 0 {
		return nil, errors.New("reputation: Nameservers is empty")
	}
	out := make([]string, len(n))
	for i, s := range n {
		ap, err := parseNameserver(s)
		if err != nil {
			return nil, err
		}
		out[i] = ap.String()
	}
	return out, nil
}

func parseNameserver(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 {
			return netip.AddrPort{}, fmt.Errorf("reputation: nameserver %q has port 0", s)
		}
		return ap, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(a, 53), nil
	}
	return netip.AddrPort{}, fmt.Errorf("reputation: nameserver %q is not an IP address with an optional port, such as 127.0.0.1 or [::1]:53", s)
}

func systemNameservers(path string) (Nameservers, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reputation: no resolver configured and %s cannot be read (%v); set Config.Resolver, for example to reputation.Nameservers{\"127.0.0.1\"}", path, err)
	}
	ns := parseResolvConf(b)
	if len(ns) == 0 {
		return nil, fmt.Errorf("reputation: no resolver configured and %s lists no nameserver; set Config.Resolver", path)
	}
	return ns, nil
}

func parseResolvConf(b []byte) Nameservers {
	var ns Nameservers
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() && len(ns) < maxNameservers {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		ns = append(ns, netip.AddrPortFrom(a, 53).String())
	}
	return ns
}

type finalError struct{ err error }

func (e *finalError) Error() string { return e.err.Error() }
func (e *finalError) Unwrap() error { return e.err }

func exchange(ctx context.Context, server string, q dnsmessage.Question) (*Response, error) {
	id, query, err := buildQuery(q)
	if err != nil {
		return nil, err
	}
	raw, truncated, err := sendUDP(ctx, server, id, q, query)
	if err != nil {
		return nil, err
	}
	if truncated {
		if raw, err = sendTCP(ctx, server, query); err != nil {
			return nil, &finalError{fmt.Errorf("%s truncated its UDP reply and the TCP retry failed: %w", server, err)}
		}
	}
	return parseResponse(raw, id, q, server)
}

func buildQuery(q dnsmessage.Question) (uint16, []byte, error) {
	var b [2]byte
	_, _ = rand.Read(b[:])
	id := binary.BigEndian.Uint16(b[:])
	builder := dnsmessage.NewBuilder(make([]byte, 0, 512), dnsmessage.Header{ID: id, RecursionDesired: true})
	builder.EnableCompression()
	if err := builder.StartQuestions(); err != nil {
		return 0, nil, err
	}
	if err := builder.Question(q); err != nil {
		return 0, nil, err
	}
	if err := builder.StartAdditionals(); err != nil {
		return 0, nil, err
	}
	var rh dnsmessage.ResourceHeader
	if err := rh.SetEDNS0(ednsPayload, dnsmessage.RCodeSuccess, false); err != nil {
		return 0, nil, err
	}
	if err := builder.OPTResource(rh, dnsmessage.OPTResource{}); err != nil {
		return 0, nil, err
	}
	msg, err := builder.Finish()
	return id, msg, err
}

func dial(ctx context.Context, network, server string) (net.Conn, func() bool, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, server)
	if err != nil {
		return nil, nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	return conn, stop, nil
}

func sendUDP(ctx context.Context, server string, id uint16, q dnsmessage.Question, query []byte) ([]byte, bool, error) {
	conn, stop, err := dial(ctx, "udp", server)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	defer stop()
	if _, err := conn.Write(query); err != nil {
		return nil, false, err
	}
	buf := make([]byte, udpBufferSize)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, false, err
		}
		h, ok := matches(buf[:n], id, q)
		if !ok {
			continue
		}
		return buf[:n], h.Truncated, nil
	}
}

func sendTCP(ctx context.Context, server string, query []byte) ([]byte, error) {
	conn, stop, err := dial(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer stop()
	framed := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(query)), uint16(len(query)))
	if _, err := conn.Write(append(framed, query...)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	raw := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func matches(raw []byte, id uint16, q dnsmessage.Question) (dnsmessage.Header, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil || h.ID != id || !h.Response {
		return h, false
	}
	got, err := p.Question()
	if err != nil {
		return h, false
	}
	return h, sameQuestion(got, q)
}

func sameQuestion(a, b dnsmessage.Question) bool {
	return a.Type == b.Type && a.Class == b.Class && strings.EqualFold(a.Name.String(), b.Name.String())
}

func malformed(server, format string, args ...any) error {
	return fmt.Errorf("%w from %s: %s", ErrMalformedResponse, server, fmt.Sprintf(format, args...))
}

func parseResponse(raw []byte, id uint16, q dnsmessage.Question, server string) (*Response, error) {
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil {
		return nil, malformed(server, "header: %v", err)
	}
	if h.ID != id || !h.Response {
		return nil, malformed(server, "reply does not match the query ID")
	}
	if h.OpCode != 0 {
		return nil, malformed(server, "opcode %d", h.OpCode)
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil, malformed(server, "question: %v", err)
	}
	if len(qs) != 1 || !sameQuestion(qs[0], q) {
		return nil, malformed(server, "reply answers a different question")
	}

	resp := &Response{Server: server, RCode: RCode(h.RCode)}
	aRecords := map[string][]netip.Addr{}
	cnames := map[string]string{}
	ttls := map[string]uint32{}
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, malformed(server, "answer: %v", err)
		}
		owner := strings.ToLower(rh.Name.String())
		switch {
		case rh.Type == dnsmessage.TypeA && rh.Class == dnsmessage.ClassINET:
			r, err := p.AResource()
			if err != nil {
				return nil, malformed(server, "A record: %v", err)
			}
			aRecords[owner] = append(aRecords[owner], netip.AddrFrom4(r.A))
			ttls[owner] = minTTL(ttls, owner, rh.TTL)
		case rh.Type == dnsmessage.TypeCNAME && rh.Class == dnsmessage.ClassINET:
			r, err := p.CNAMEResource()
			if err != nil {
				return nil, malformed(server, "CNAME record: %v", err)
			}
			target := strings.ToLower(r.CNAME.String())
			if !printable(target) {
				return nil, malformed(server, "CNAME target with bytes outside printable ASCII")
			}
			cnames[owner] = target
			ttls["cname "+owner] = rh.TTL
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, malformed(server, "answer: %v", err)
			}
		}
	}

	name := strings.ToLower(q.Name.String())
	ttl, hasTTL := uint32(0), false
	take := func(t uint32) {
		if !hasTTL || t < ttl {
			ttl, hasTTL = t, true
		}
	}
	for range maxCNAMEChain {
		target, ok := cnames[name]
		if !ok {
			break
		}
		take(ttls["cname "+name])
		resp.CNAMEs = append(resp.CNAMEs, target)
		name = target
	}
	if _, loop := cnames[name]; loop {
		return nil, malformed(server, "CNAME chain longer than %d", maxCNAMEChain)
	}
	resp.Addrs = aRecords[name]
	if len(resp.Addrs) > 0 {
		take(ttls[name])
	}
	if len(resp.Addrs) == 0 && len(resp.CNAMEs) == 0 && (len(aRecords) > 0 || len(cnames) > 0) {
		return nil, malformed(server, "the answer section holds records only for other names")
	}

	for {
		rh, err := p.AuthorityHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, malformed(server, "authority: %v", err)
		}
		if rh.Type != dnsmessage.TypeSOA || resp.SOA != "" {
			if err := p.SkipAuthority(); err != nil {
				return nil, malformed(server, "authority: %v", err)
			}
			continue
		}
		r, err := p.SOAResource()
		if err != nil {
			return nil, malformed(server, "SOA record: %v", err)
		}
		resp.SOA = strings.ToLower(rh.Name.String())
		if !printable(resp.SOA) {
			return nil, malformed(server, "SOA owner with bytes outside printable ASCII")
		}
		if len(resp.Addrs) == 0 {
			take(min(rh.TTL, r.MinTTL))
		}
	}

	for {
		rh, err := p.AdditionalHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, malformed(server, "additional: %v", err)
		}
		if rh.Type != dnsmessage.TypeOPT {
			if err := p.SkipAdditional(); err != nil {
				return nil, malformed(server, "additional: %v", err)
			}
			continue
		}
		r, err := p.OPTResource()
		if err != nil {
			return nil, malformed(server, "OPT record: %v", err)
		}
		resp.RCode = RCode(rh.ExtendedRCode(h.RCode))
		for _, o := range r.Options {
			if o.Code != 15 {
				continue
			}
			if len(o.Data) < 2 {
				return nil, malformed(server, "Extended DNS Error option shorter than 2 bytes")
			}
			resp.ExtendedErrors = append(resp.ExtendedErrors, ExtendedError{
				Code: binary.BigEndian.Uint16(o.Data),
				Text: string(o.Data[2:]),
			})
		}
	}
	resp.TTL = time.Duration(ttl) * time.Second
	return resp, nil
}

func minTTL(ttls map[string]uint32, key string, ttl uint32) uint32 {
	if old, ok := ttls[key]; ok && old < ttl {
		return old
	}
	return ttl
}

func printable(name string) bool {
	for i := 0; i < len(name); i++ {
		if name[i] <= ' ' || name[i] > '~' {
			return false
		}
	}
	return true
}
