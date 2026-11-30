package reputation

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// Provider describes one DNS-based list: where to query it, which targets
// it takes, and what each answer means according to its operator. It is
// data, not code: the Checker builds every query name (RFC 5782) and
// interprets every answer, so New can validate a Provider completely.
//
// The built-in providers are returned by SpamhausZEN, SpamhausZENDQS,
// SpamhausDBL, SpamhausDBLDQS and SpamCop. A custom provider is a literal
// of this type; read the list operator's usage terms before querying it.
type Provider struct {
	// Name identifies the provider in results, such as "spamhaus-zen":
	// lowercase letters, digits and hyphens, starting with a letter, at
	// most 63 characters, unique within a Checker.
	Name string

	// Zone is the DNS zone queried, such as "zen.spamhaus.org", without
	// the key.
	Zone string

	// Key, when set, is an access key that the operator places as the
	// first label of the query zone, as in "<key>.zen.dq.spamhaus.net". It
	// must be one DNS label. It is replaced by "<key>" in every name and
	// message a Checker returns, but it is visible to every DNS server
	// that sees the query.
	Key string

	// KeyRequired makes New reject the provider when Key is empty, for a
	// list that answers only queries carrying a key.
	KeyRequired bool

	// IPv4, IPv6 and Domains say which targets the list takes. A Checker
	// returns StatusUnsupported for the others without sending a query.
	IPv4    bool
	IPv6    bool
	Domains bool

	// Codes are the documented A record values. An answer is matched
	// against them in order, and the first match decides; at least one
	// code must be a listing.
	Codes []Code

	// Bitmask says the list answers one A record whose last octet is a sum
	// of bits, one per sublist (RFC 5782 section 2.3), as SURBL does. Error
	// codes are then matched first, as exact values. Each listing code
	// names one bit, the last octet of its Addr, and an answer reports
	// every listing whose bit is set; bits no code names are reported as
	// undocumented. The second and third octets of an answer are ignored.
	Bitmask bool

	// Tests are the entries the operator keeps listed and unlisted for
	// testing (RFC 5782 section 5). The zero value of each field means the
	// RFC 5782 entry.
	Tests TestEntries

	// Remediation is an https URL where the operator of a listed target can
	// look up the listing and request removal. "{target}" is replaced by
	// the checked address or domain. It is informational: the package never
	// requests it.
	Remediation string

	// Documentation is the https URL of the page the codes come from.
	Documentation string
}

// Code is one documented A record value, or an inclusive range of them,
// and what the list operator says it means. Exactly one of Category and
// Error is set.
type Code struct {
	// Addr is the value, such as 127.0.0.2. It must be in 127.0.0.0/8.
	Addr netip.Addr

	// Last, when valid, makes the code a range from Addr to Last.
	Last netip.Addr

	// Category, for a listing, is a short stable name for what the value
	// says, such as "sbl" or "phish": lowercase letters, digits and
	// underscores.
	Category string

	// Error, for an operational error code, is the reason it is reported
	// with: ReasonAccessDenied, ReasonRateLimited or ReasonProviderError.
	Error Reason

	// Meaning is the operator's description, in one sentence.
	Meaning string
}

// TestEntries are a list's test entries. Listed entries must be listed by
// the list and unlisted entries must not. A Checker queries one of them
// after each answer to confirm it (see Checker.CheckIP).
type TestEntries struct {
	ListedIPv4   netip.Addr // default 127.0.0.2
	UnlistedIPv4 netip.Addr // default 127.0.0.1
	ListedIPv6   netip.Addr // default ::ffff:7f00:2
	UnlistedIPv6 netip.Addr // default ::ffff:7f00:1

	// ListedDomain and UnlistedDomain are names queried under the zone,
	// default "test" and "invalid".
	ListedDomain   string
	UnlistedDomain string
}

func (t TestEntries) withDefaults() TestEntries {
	if !t.ListedIPv4.IsValid() {
		t.ListedIPv4 = netip.MustParseAddr("127.0.0.2")
	}
	if !t.UnlistedIPv4.IsValid() {
		t.UnlistedIPv4 = netip.MustParseAddr("127.0.0.1")
	}
	if !t.ListedIPv6.IsValid() {
		t.ListedIPv6 = netip.MustParseAddr("::ffff:7f00:2")
	}
	if !t.UnlistedIPv6.IsValid() {
		t.UnlistedIPv6 = netip.MustParseAddr("::ffff:7f00:1")
	}
	if t.ListedDomain == "" {
		t.ListedDomain = "test"
	}
	if t.UnlistedDomain == "" {
		t.UnlistedDomain = "invalid"
	}
	return t
}

type provider struct {
	Provider
	zone  string
	shown string
}

const (
	maxIPv4Zone = 253 - 15 - 1
	maxIPv6Zone = 253 - 63 - 1
)

var loopback4 = netip.MustParsePrefix("127.0.0.0/8")

func compileProvider(p Provider) (*provider, error) {
	bad := func(format string, args ...any) error {
		name := p.Name
		if name == "" {
			name = "(unnamed)"
		}
		return fmt.Errorf("%w: provider %s: %s", ErrInvalidConfig, name, fmt.Sprintf(format, args...))
	}
	if !validName(p.Name) {
		return nil, bad("Name %q must be lowercase letters, digits and hyphens, start with a letter and have at most 63 characters", p.Name)
	}
	if !p.IPv4 && !p.IPv6 && !p.Domains {
		return nil, bad("set at least one of IPv4, IPv6 and Domains")
	}
	zone := strings.ToLower(strings.TrimSuffix(p.Zone, "."))
	if !validHostname(zone, 2) {
		return nil, bad("Zone %q is not a DNS name of two or more labels of letters, digits and hyphens", p.Zone)
	}
	c := &provider{Provider: p, zone: zone, shown: zone}
	c.Provider.Zone = zone
	if p.KeyRequired && p.Key == "" {
		return nil, bad("Key is required: this list answers only queries that carry your access key")
	}
	if p.Key != "" {
		if !validLabel(p.Key) {
			return nil, bad("Key must be one DNS label of at most 63 letters, digits and hyphens")
		}
		c.Provider.Key = strings.ToLower(p.Key)
		c.zone = c.Provider.Key + "." + zone
		c.shown = "<key>." + zone
	}
	if p.IPv4 && len(c.zone) > maxIPv4Zone {
		return nil, bad("the zone with its key is %d octets; IPv4 queries need at most %d", len(c.zone), maxIPv4Zone)
	}
	if p.IPv6 && len(c.zone) > maxIPv6Zone {
		return nil, bad("the zone with its key is %d octets; IPv6 queries need at most %d", len(c.zone), maxIPv6Zone)
	}

	listing := false
	c.Codes = make([]Code, len(p.Codes))
	for i, code := range p.Codes {
		if err := validCode(code); err != nil {
			return nil, bad("Codes[%d]: %v", i, err)
		}
		if p.Bitmask && code.Category != "" {
			bit := code.Addr.As4()[3]
			if code.Last.IsValid() || bit == 0 || bit&(bit-1) != 0 {
				return nil, bad("Codes[%d]: in a bitmask list a listing code is one bit, such as 127.0.0.8, without Last", i)
			}
		}
		for j := range i {
			prev := c.Codes[j]
			switch {
			case p.Bitmask && code.Category != "" && prev.Category != "":
				if prev.Addr.As4()[3] == code.Addr.As4()[3] {
					return nil, bad("Codes[%d] and Codes[%d] name the same bit", j, i)
				}
			case p.Bitmask && (code.Category != "") != (prev.Category != ""):
			case covers(prev, code):
				return nil, bad("Codes[%d] (%s) is never matched: Codes[%d] covers it", i, codeRange(code), j)
			}
		}
		listing = listing || code.Category != ""
		c.Codes[i] = code
	}
	if !listing {
		return nil, bad("Codes must include at least one listing code")
	}

	c.Tests = p.Tests.withDefaults()
	t := c.Tests
	if !t.ListedIPv4.Is4() || !t.UnlistedIPv4.Is4() || t.ListedIPv4 == t.UnlistedIPv4 {
		return nil, bad("Tests: the IPv4 entries must be two different IPv4 addresses")
	}
	if !t.ListedIPv6.Is6() || !t.UnlistedIPv6.Is6() || t.ListedIPv6 == t.UnlistedIPv6 || t.ListedIPv6.Zone() != "" || t.UnlistedIPv6.Zone() != "" {
		return nil, bad("Tests: the IPv6 entries must be two different IPv6 addresses without zones")
	}
	for _, d := range []*string{&c.Tests.ListedDomain, &c.Tests.UnlistedDomain} {
		*d = strings.ToLower(strings.TrimSuffix(*d, "."))
		if !validHostname(*d, 1) {
			return nil, bad("Tests: %q is not a DNS name", *d)
		}
		if p.Domains && len(*d)+1+len(c.zone) > 253 {
			return nil, bad("Tests: the query for %q is longer than 253 octets", *d)
		}
	}
	if c.Tests.ListedDomain == c.Tests.UnlistedDomain {
		return nil, bad("Tests: ListedDomain and UnlistedDomain are the same")
	}
	for _, u := range []struct{ field, value string }{{"Remediation", p.Remediation}, {"Documentation", p.Documentation}} {
		if u.value == "" {
			continue
		}
		parsed, err := url.Parse(strings.ReplaceAll(u.value, "{target}", "x"))
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return nil, bad("%s %q is not an https URL", u.field, u.value)
		}
	}
	return c, nil
}

func validCode(c Code) error {
	if !c.Addr.Is4() || !loopback4.Contains(c.Addr) {
		return fmt.Errorf("value %v is not in 127.0.0.0/8", c.Addr)
	}
	if c.Last.IsValid() && (!c.Last.Is4() || !loopback4.Contains(c.Last) || c.Last.Less(c.Addr)) {
		return fmt.Errorf("range end %v is not in 127.0.0.0/8 at or after %v", c.Last, c.Addr)
	}
	switch {
	case c.Category != "" && c.Error != "":
		return fmt.Errorf("set Category or Error, not both")
	case c.Category != "":
		if strings.Trim(c.Category, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			return fmt.Errorf("category %q must be lowercase letters, digits and underscores", c.Category)
		}
	case c.Error != "":
		if c.Error != ReasonAccessDenied && c.Error != ReasonRateLimited && c.Error != ReasonProviderError {
			return fmt.Errorf("error reason %q must be ReasonAccessDenied, ReasonRateLimited or ReasonProviderError", c.Error)
		}
	default:
		return fmt.Errorf("set Category for a listing or Error for an operational error code")
	}
	if strings.TrimSpace(c.Meaning) == "" {
		return fmt.Errorf("the meaning is empty")
	}
	return nil
}

func (c Code) last() netip.Addr {
	if c.Last.IsValid() {
		return c.Last
	}
	return c.Addr
}

func (c Code) matches(a netip.Addr) bool {
	return !a.Less(c.Addr) && !c.last().Less(a)
}

func (c Code) answer(a netip.Addr) Answer {
	return Answer{Addr: a, Category: c.Category, Error: c.Error, Meaning: c.Meaning}
}

func (p *provider) decode(a netip.Addr) []Answer {
	if !p.Bitmask {
		for _, code := range p.Codes {
			if code.matches(a) {
				return []Answer{code.answer(a)}
			}
		}
		return []Answer{{Addr: a}}
	}
	for _, code := range p.Codes {
		if code.Error != "" && code.matches(a) {
			return []Answer{code.answer(a)}
		}
	}
	last := a.As4()[3]
	var known byte
	var out []Answer
	for _, code := range p.Codes {
		if code.Category == "" {
			continue
		}
		bit := code.Addr.As4()[3]
		known |= bit
		if last&bit != 0 {
			out = append(out, code.answer(a))
		}
	}
	if len(out) == 0 || last&^known != 0 {
		out = append(out, Answer{Addr: a})
	}
	return out
}

func covers(outer, inner Code) bool {
	return !inner.Addr.Less(outer.Addr) && !outer.last().Less(inner.last())
}

func codeRange(c Code) string {
	if c.Last.IsValid() && c.Last != c.Addr {
		return c.Addr.String() + "-" + c.Last.String()
	}
	return c.Addr.String()
}

func validName(s string) bool {
	if s == "" || len(s) > 63 || s[0] < 'a' || s[0] > 'z' || strings.HasSuffix(s, "-") {
		return false
	}
	return strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
}

func validLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

func validHostname(s string, minLabels int) bool {
	if len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < minLabels {
		return false
	}
	for _, l := range labels {
		if !validLabel(l) {
			return false
		}
	}
	return true
}

func (p *provider) supports(t TargetType) bool {
	switch t {
	case TargetIPv4:
		return p.IPv4
	case TargetIPv6:
		return p.IPv6
	default:
		return p.Domains
	}
}

func (p *provider) testEntry(t TargetType, listed bool) string {
	tests := p.Tests
	switch {
	case t == TargetIPv4 && listed:
		return reverseIPv4(tests.ListedIPv4)
	case t == TargetIPv4:
		return reverseIPv4(tests.UnlistedIPv4)
	case t == TargetIPv6 && listed:
		return reverseIPv6(tests.ListedIPv6)
	case t == TargetIPv6:
		return reverseIPv6(tests.UnlistedIPv6)
	case listed:
		return tests.ListedDomain
	default:
		return tests.UnlistedDomain
	}
}

func (p *provider) testTarget(t TargetType, listed bool) string {
	tests := p.Tests
	switch {
	case t == TargetIPv4 && listed:
		return tests.ListedIPv4.String()
	case t == TargetIPv4:
		return tests.UnlistedIPv4.String()
	case t == TargetIPv6 && listed:
		return tests.ListedIPv6.String()
	case t == TargetIPv6:
		return tests.UnlistedIPv6.String()
	case listed:
		return tests.ListedDomain
	default:
		return tests.UnlistedDomain
	}
}

func (p *provider) query(label string) (sent, shown string) {
	return label + "." + p.zone + ".", label + "." + p.shown + "."
}

func (p *provider) remediation(target string) string {
	return strings.ReplaceAll(p.Remediation, "{target}", target)
}
