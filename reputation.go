// Package reputation checks IP addresses and domains against DNS-based
// reputation lists (DNSBLs and domain blocklists, RFC 5782) and reports
// what each list said, how sure that answer is, and the DNS evidence
// behind it.
//
//	checker, err := reputation.New(reputation.Config{
//		Providers: []reputation.Provider{reputation.SpamhausZEN(), reputation.SpamCop()},
//	})
//	if err != nil {
//		return err // invalid configuration
//	}
//	report, err := checker.CheckIP(ctx, addr)
//	if err != nil {
//		return err // invalid address, or ctx ended
//	}
//	for _, res := range report.Results {
//		fmt.Println(res) // spamhaus-zen listed: sbl (127.0.0.2)
//	}
//
// Each provider's answer becomes one of five statuses. StatusListed and
// StatusNotListed are observations; StatusUnknown, StatusError and
// StatusUnsupported say why there is none, with a Reason. A timeout, a DNS
// failure, a refusal code such as Spamhaus's 127.255.255.254 and an
// undocumented code are never reported as listed or not listed.
//
// Every definitive answer is confirmed with the list's test entries (RFC
// 5782 section 5), queried through the same resolver: a negative answer
// counts only if the always-listed entry is listed, and a listing counts
// only if the never-listed entry is not. Public and cloud resolvers that a
// list blocks often answer NXDOMAIN for everything, so without this check
// a blocked resolver would look like a clean result.
//
// A listing is a reputation signal published by one operator under its
// own policy. It does not decide whether a message is delivered, and a
// target that no list reports can still be rejected.
//
// Each query discloses the target to the configured DNS resolver and to
// the list operator. The package sends no other network traffic, keeps no
// state between checks, starts no background work, writes no logs, and
// reads no files except /etc/resolv.conf in New when Config.Resolver is
// nil. Remediation URLs are returned as strings and never requested.
package reputation

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// ErrInvalidConfig is returned, wrapped, by New when the Config or one of
// its providers is invalid. The message names the field and the rule.
var ErrInvalidConfig = errors.New("reputation: invalid configuration")

// Defaults for the zero values of Config fields.
const (
	DefaultTimeout     = 5 * time.Second
	DefaultConcurrency = 8
)

// Config configures a Checker. Only Providers is required.
type Config struct {
	// Providers are the lists to check, in the order results are reported.
	// At least one is required. The package enables no list by default:
	// each operator has usage terms, and the caller must meet them.
	Providers []Provider

	// Resolver sends the DNS queries. Nil means Nameservers read from
	// /etc/resolv.conf when New is called; New fails if there are none, as
	// on Windows. Lists refuse many public and cloud resolvers, so a
	// recursive resolver you run yourself gives the most definitive
	// results.
	Resolver Resolver

	// Timeout bounds the lookups of one provider for one check: the query
	// and the test entry that confirms it. Zero means DefaultTimeout.
	Timeout time.Duration

	// Concurrency is how many providers one check queries at once. Zero
	// means DefaultConcurrency.
	Concurrency int
}

// Checker checks targets against a fixed set of providers. It is
// immutable and safe for concurrent use.
type Checker struct {
	providers   []*provider
	resolver    Resolver
	timeout     time.Duration
	concurrency int
}

// New validates cfg and returns a Checker. The providers are copied, so
// later changes to cfg do not affect the Checker. The error wraps
// ErrInvalidConfig, or describes why /etc/resolv.conf gave no resolver.
func New(cfg Config) (*Checker, error) {
	if len(cfg.Providers) == 0 {
		return nil, fmt.Errorf("%w: Providers is empty; add at least one, such as reputation.SpamhausZEN()", ErrInvalidConfig)
	}
	if cfg.Timeout < 0 {
		return nil, fmt.Errorf("%w: Timeout is negative", ErrInvalidConfig)
	}
	if cfg.Concurrency < 0 {
		return nil, fmt.Errorf("%w: Concurrency is negative", ErrInvalidConfig)
	}
	c := &Checker{resolver: cfg.Resolver, timeout: cfg.Timeout, concurrency: cfg.Concurrency}
	if c.timeout == 0 {
		c.timeout = DefaultTimeout
	}
	if c.concurrency == 0 {
		c.concurrency = DefaultConcurrency
	}
	seen := map[string]bool{}
	for _, p := range cfg.Providers {
		compiled, err := compileProvider(p)
		if err != nil {
			return nil, err
		}
		if seen[compiled.Name] {
			return nil, fmt.Errorf("%w: two providers are named %q", ErrInvalidConfig, compiled.Name)
		}
		seen[compiled.Name] = true
		c.providers = append(c.providers, compiled)
	}
	switch r := c.resolver.(type) {
	case nil:
		ns, err := systemNameservers("/etc/resolv.conf")
		if err != nil {
			return nil, err
		}
		c.resolver = ns
	case Nameservers:
		if _, err := r.addrs(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
		c.resolver = slices.Clone(r)
	}
	return c, nil
}

// CheckIP checks an IPv4 or IPv6 address against every provider.
//
// IPv4-mapped IPv6 addresses (::ffff:192.0.2.1) and addresses in the NAT64
// well-known prefix 64:ff9b::/96 are checked as the IPv4 address they
// carry. Addresses that are not globally reachable, according to the IANA
// special-purpose address registries, are rejected with ErrInvalidTarget
// and no query: private, shared (CGNAT), loopback, link-local, multicast,
// benchmarking and reserved space, and IPv6 outside 2000::/3. The
// documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
// 2001:db8::/32, 3fff::/20) are accepted so examples and tests work.
//
// The returned error is non-nil only when the problem is on the caller's
// side:
//
//   - The address cannot be checked: the Report is nil and the error wraps
//     ErrInvalidTarget.
//   - ctx ended before every provider finished: the Report holds every
//     result, the unfinished ones with StatusError and ReasonCanceled, and
//     the error wraps the context's cause.
//
// Everything a resolver or list does, including not answering within
// Config.Timeout, is a Result, and the error is nil.
//
// A provider that answers is asked one more question, about its test
// entry, through the nameserver that answered: the unlisted entry after a
// listing, the listed entry after a negative answer. So a check asks each
// provider about two names. Resolvers usually answer the second one from
// their cache.
func (c *Checker) CheckIP(ctx context.Context, addr netip.Addr) (*Report, error) {
	t, err := ipTarget(addr)
	if err != nil {
		return nil, err
	}
	return c.check(ctx, t)
}

// CheckDomain checks a domain or host name against every provider that
// lists domains, as CheckIP does for addresses.
//
// The name is normalized before it is queried: one trailing dot is
// removed, it is lowercased, and an internationalized name is converted
// to its ASCII form (IDNA2008 with UTS #46 non-transitional mapping), so
// "Bücher.example." is queried as "xn--bcher-kva.example". The name is
// queried exactly as given otherwise: a subdomain is not reduced to its
// registered domain. Names that cannot be checked are rejected with
// ErrInvalidTarget and no query: empty names, names with whitespace, IP
// addresses, invalid labels (including underscores), names over 253
// octets, single-label names, and names under .local, .localhost,
// .internal, .alt, .onion and .arpa, which exist only on private networks
// or outside the DNS.
func (c *Checker) CheckDomain(ctx context.Context, name string) (*Report, error) {
	t, err := domainTarget(name)
	if err != nil {
		return nil, err
	}
	return c.check(ctx, t)
}

var errProviderTimeout = errors.New("provider timeout")

func (c *Checker) check(ctx context.Context, t target) (*Report, error) {
	report := &Report{Target: t.text, Type: t.typ, Start: time.Now(), Results: make([]Result, len(c.providers))}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(c.concurrency, len(c.providers)) {
		wg.Go(func() {
			for i := range jobs {
				report.Results[i] = c.checkProvider(ctx, c.providers[i], t)
			}
		})
	}
	for i := range c.providers {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	report.Duration = time.Since(report.Start)
	for _, res := range report.Results {
		if res.Reason == ReasonCanceled {
			return report, fmt.Errorf("reputation: check of %s stopped before every provider answered: %w", t.text, context.Cause(ctx))
		}
	}
	return report, nil
}

type outcomeKind int

const (
	kindListed outcomeKind = iota
	kindNegative
	kindUnknown
	kindError
)

type outcome struct {
	kind    outcomeKind
	reason  Reason
	err     error
	lookup  *Lookup
	answers []Answer
}

func (c *Checker) checkProvider(ctx context.Context, p *provider, t target) (res Result) {
	start := time.Now()
	res = Result{Provider: p.Name, Zone: p.shown}
	defer func() { res.Duration = time.Since(start) }()

	if !p.supports(t.typ) {
		res.Status, res.Reason = StatusUnsupported, ReasonUnsupportedTarget
		res.Err = fmt.Errorf("%s does not list %s", p.Name, typeNoun(t.typ))
		return res
	}
	sent, shown := p.query(t.label)
	if len(sent) > 254 {
		res.Status, res.Reason = StatusUnsupported, ReasonQueryTooLong
		res.Err = fmt.Errorf("the query name under %s would be %d octets; DNS allows 253", p.shown, len(sent)-1)
		return res
	}
	if err := ctx.Err(); err != nil {
		res.Status, res.Reason, res.Err = StatusError, ReasonCanceled, err
		return res
	}

	pctx, cancel := context.WithTimeoutCause(ctx, c.timeout, errProviderTimeout)
	defer cancel()
	first := c.lookup(ctx, pctx, c.resolver, p, sent, shown)
	res.Query, res.Answers = first.lookup, first.answers
	confirm := func(listed bool) outcome {
		testSent, testShown := p.query(p.testEntry(t.typ, listed))
		second := c.lookup(ctx, pctx, c.pinned(first.lookup.Response), p, testSent, testShown)
		res.Test = second.lookup
		a, b := first.lookup.Response.Server, serverOf(second.lookup)
		if second.kind != kindError && a != "" && b != "" && a != b {
			return outcome{kind: kindUnknown, err: fmt.Errorf("the answer came from %s and its test entry from %s, so the test entry does not confirm it", a, b)}
		}
		return second
	}

	switch first.kind {
	case kindListed:
		test := p.testTarget(t.typ, false)
		second := confirm(false)
		switch second.kind {
		case kindNegative:
			res.Status = StatusListed
			res.Remediation = p.remediation(t.text)
		case kindListed:
			res.Status, res.Reason = StatusUnknown, ReasonUnverified
			res.Err = fmt.Errorf("the list also lists its unlisted test entry %s, so it may be answering every query; the listing cannot be trusted", test)
		default:
			res.Status, res.Reason, res.Err = verificationFailure(second, test)
		}
	case kindNegative:
		test := p.testTarget(t.typ, true)
		second := confirm(true)
		switch second.kind {
		case kindListed:
			res.Status = StatusNotListed
		case kindNegative:
			res.Status, res.Reason = StatusUnknown, ReasonUnverified
			res.Err = fmt.Errorf("the list's test entry %s, which it always lists, was not listed either, so the negative answer cannot be trusted: the provider may refuse this resolver, or the list may be offline", test)
		default:
			res.Status, res.Reason, res.Err = verificationFailure(second, test)
		}
	case kindUnknown:
		res.Status, res.Reason, res.Err = StatusUnknown, first.reason, first.err
	default:
		res.Status, res.Reason, res.Err = StatusError, first.reason, first.err
	}
	return res
}

func (c *Checker) pinned(first *Response) Resolver {
	if _, ok := c.resolver.(Nameservers); ok && first != nil && first.Server != "" {
		return Nameservers{first.Server}
	}
	return c.resolver
}

func serverOf(l *Lookup) string {
	if l == nil || l.Response == nil {
		return ""
	}
	return l.Response.Server
}

func verificationFailure(o outcome, test string) (Status, Reason, error) {
	if o.kind == kindError {
		return StatusError, o.reason, fmt.Errorf("test entry %s: %w", test, o.err)
	}
	return StatusUnknown, ReasonUnverified, fmt.Errorf("test entry %s could not confirm the answer: %w", test, o.err)
}

func typeNoun(t TargetType) string {
	switch t {
	case TargetIPv4:
		return "IPv4 addresses"
	case TargetIPv6:
		return "IPv6 addresses"
	default:
		return "domains"
	}
}

func (c *Checker) lookup(caller, ctx context.Context, r Resolver, p *provider, sent, shown string) outcome {
	l := &Lookup{Name: shown}
	resp, err := r.LookupA(ctx, sent)
	if err != nil {
		reason, msg := classifyLookupError(caller, ctx, err, c.timeout)
		return outcome{kind: kindError, reason: reason, err: redact(msg, p), lookup: l}
	}
	if resp == nil {
		return outcome{kind: kindError, reason: ReasonMalformed, err: fmt.Errorf("%w: the resolver returned no response and no error", ErrMalformedResponse), lookup: l}
	}
	o := interpret(p, resp, sent)
	l.Response = redactResponse(resp, p)
	o.lookup = l
	if o.err != nil {
		o.err = redact(o.err, p)
	}
	return o
}

func classifyLookupError(caller, ctx context.Context, err error, timeout time.Duration) (Reason, error) {
	var te interface{ Timeout() bool }
	switch {
	case caller.Err() != nil:
		return ReasonCanceled, err
	case errors.Is(context.Cause(ctx), errProviderTimeout) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &te) && te.Timeout():
		return ReasonTimeout, fmt.Errorf("no answer within %v: %w", timeout, err)
	case errors.Is(err, ErrMalformedResponse):
		return ReasonMalformed, err
	default:
		return ReasonNetwork, err
	}
}

type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

func redact(err error, p *provider) error {
	msg := redactString(err.Error(), p.Key)
	if msg == err.Error() {
		return err
	}
	return &redactedError{msg: msg, err: err}
}

func redactString(s, key string) string {
	if key == "" {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if i+len(key) <= len(s) && strings.EqualFold(s[i:i+len(key)], key) {
			b.WriteString("<key>")
			i += len(key)
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func redactResponse(resp *Response, p *provider) *Response {
	out := *resp
	out.Addrs = slices.Clone(resp.Addrs)
	if p.Key == "" {
		out.CNAMEs = slices.Clone(resp.CNAMEs)
		out.ExtendedErrors = slices.Clone(resp.ExtendedErrors)
		return &out
	}
	out.SOA = redactString(resp.SOA, p.Key)
	out.CNAMEs = make([]string, len(resp.CNAMEs))
	for i, c := range resp.CNAMEs {
		out.CNAMEs[i] = redactString(c, p.Key)
	}
	out.ExtendedErrors = make([]ExtendedError, len(resp.ExtendedErrors))
	for i, e := range resp.ExtendedErrors {
		out.ExtendedErrors[i] = ExtendedError{Code: e.Code, Text: redactString(e.Text, p.Key)}
	}
	return &out
}

var (
	edeFiltered = []uint16{4, 15, 16, 17}
	edeStale    = []uint16{3, 19}
)

func interpret(p *provider, resp *Response, sent string) outcome {
	switch resp.RCode {
	case RCodeNoError, RCodeNXDomain:
	case RCodeServFail:
		return outcome{kind: kindError, reason: ReasonServFail, err: rcodeError(resp)}
	case RCodeRefused:
		return outcome{kind: kindError, reason: ReasonRefused, err: rcodeError(resp)}
	default:
		return outcome{kind: kindError, reason: ReasonRCode, err: rcodeError(resp)}
	}
	for _, target := range resp.CNAMEs {
		if !inZone(target, p.zone) {
			return outcome{kind: kindError, reason: ReasonUnexpectedAnswer, err: fmt.Errorf("the answer is a CNAME to %q, outside %s, so it did not come from the list", target, p.shown)}
		}
	}
	if resp.RCode == RCodeNXDomain && len(resp.Addrs) > 0 {
		return outcome{kind: kindError, reason: ReasonUnexpectedAnswer, err: errors.New("the resolver answered NXDOMAIN together with A records, which contradict each other")}
	}

	what := "NXDOMAIN"
	switch {
	case len(resp.Addrs) > 0:
		what = "A records"
	case resp.RCode == RCodeNoError:
		what = "NOERROR without A records"
	}
	for _, e := range resp.ExtendedErrors {
		if slices.Contains(edeFiltered, e.Code) {
			return outcome{kind: kindUnknown, reason: ReasonFiltered, err: fmt.Errorf("the resolver answered %s with %v: its own policy produced the answer, not the list", what, e)}
		}
		if slices.Contains(edeStale, e.Code) {
			return outcome{kind: kindUnknown, reason: ReasonStale, err: fmt.Errorf("the resolver answered %s from a stale cache (%v), so the list may be unreachable", what, e)}
		}
	}
	if len(resp.Addrs) > 0 {
		return interpretAddrs(p, resp.Addrs)
	}
	if resp.SOA != "" && !authorityFor(resp.SOA, sent) {
		return outcome{kind: kindUnknown, reason: ReasonFiltered, err: fmt.Errorf("the resolver answered %s with the SOA of %q, which does not own the query name, so the resolver made up the answer", what, resp.SOA)}
	}
	return outcome{kind: kindNegative}
}

func interpretAddrs(p *provider, addrs []netip.Addr) outcome {
	sorted := slices.Clone(addrs)
	slices.SortFunc(sorted, netip.Addr.Compare)
	sorted = slices.Compact(sorted)
	var outside []string
	for _, a := range sorted {
		if !a.Is4() || !loopback4.Contains(a) {
			outside = append(outside, a.String())
		}
	}
	if len(outside) > 0 {
		return outcome{kind: kindError, reason: ReasonUnexpectedAnswer, err: fmt.Errorf("the answer %s is outside 127.0.0.0/8, so it did not come from the list: its domain may have lapsed, or something on the path changed the answer", strings.Join(outside, ", "))}
	}
	answers := make([]Answer, len(sorted))
	listed := false
	var firstError *Answer
	var undocumented []string
	for i, a := range sorted {
		answers[i] = Answer{Addr: a}
		for _, code := range p.Codes {
			if code.matches(a) {
				answers[i] = Answer{Addr: a, Category: code.Category, Error: code.Error, Meaning: code.Meaning}
				break
			}
		}
		switch answers[i].Kind() {
		case "listing":
			listed = true
		case "error":
			if firstError == nil {
				firstError = &answers[i]
			}
		default:
			undocumented = append(undocumented, a.String())
		}
	}
	switch {
	case firstError != nil:
		return outcome{kind: kindError, reason: firstError.Error, answers: answers, err: fmt.Errorf("the list answered %s, an error code: %s", firstError.Addr, firstError.Meaning)}
	case listed:
		return outcome{kind: kindListed, answers: answers}
	default:
		return outcome{kind: kindUnknown, reason: ReasonUndocumentedCode, answers: answers, err: fmt.Errorf("the list answered %s, which %s does not document", strings.Join(undocumented, ", "), p.Name)}
	}
}

func rcodeError(resp *Response) error {
	msg := "the resolver answered " + resp.RCode.String()
	if len(resp.ExtendedErrors) > 0 {
		edes := make([]string, len(resp.ExtendedErrors))
		for i, e := range resp.ExtendedErrors {
			edes[i] = e.String()
		}
		msg += " with " + strings.Join(edes, ", ")
	}
	return errors.New(msg)
}

func trimDot(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func inZone(name, zone string) bool {
	n := trimDot(name)
	return n == zone || strings.HasSuffix(n, "."+zone)
}

func authorityFor(soa, qname string) bool {
	owner, q := trimDot(soa), trimDot(qname)
	if strings.Count(owner, ".") < 1 {
		return false
	}
	return q == owner || strings.HasSuffix(q, "."+owner)
}
