package reputation

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// ErrInvalidTarget is returned, wrapped, by CheckIP and CheckDomain when
// the target cannot be checked as given. No query is sent. The message says
// why and what to pass instead.
var ErrInvalidTarget = errors.New("reputation: invalid target")

// TargetType is the kind of target a Report is about.
type TargetType string

// Target types.
const (
	TargetIPv4   TargetType = "ipv4"
	TargetIPv6   TargetType = "ipv6"
	TargetDomain TargetType = "domain"
)

type target struct {
	typ   TargetType
	text  string
	label string
}

type special struct {
	prefix netip.Prefix
	name   string
	rfc    string
	global string
}

const ianaRegistryDate = "2025-10-09"

var specialPurpose = []special{
	{netip.MustParsePrefix("0.0.0.0/8"), `"This network"`, "RFC 791", "False"},
	{netip.MustParsePrefix("0.0.0.0/32"), `"This host on this network"`, "RFC 1122", "False"},
	{netip.MustParsePrefix("10.0.0.0/8"), "Private-Use", "RFC 1918", "False"},
	{netip.MustParsePrefix("100.64.0.0/10"), "Shared Address Space", "RFC 6598", "False"},
	{netip.MustParsePrefix("127.0.0.0/8"), "Loopback", "RFC 1122", "False"},
	{netip.MustParsePrefix("169.254.0.0/16"), "Link Local", "RFC 3927", "False"},
	{netip.MustParsePrefix("172.16.0.0/12"), "Private-Use", "RFC 1918", "False"},
	{netip.MustParsePrefix("192.0.0.0/24"), "IETF Protocol Assignments", "RFC 6890", "False"},
	{netip.MustParsePrefix("192.0.0.0/29"), "IPv4 Service Continuity Prefix", "RFC 7335", "False"},
	{netip.MustParsePrefix("192.0.0.8/32"), "IPv4 dummy address", "RFC 7600", "False"},
	{netip.MustParsePrefix("192.0.0.9/32"), "Port Control Protocol Anycast", "RFC 7723", "True"},
	{netip.MustParsePrefix("192.0.0.10/32"), "Traversal Using Relays around NAT Anycast", "RFC 8155", "True"},
	{netip.MustParsePrefix("192.0.0.170/32"), "NAT64/DNS64 Discovery", "RFC 8880", "False"},
	{netip.MustParsePrefix("192.0.0.171/32"), "NAT64/DNS64 Discovery", "RFC 8880", "False"},
	{netip.MustParsePrefix("192.0.2.0/24"), "Documentation (TEST-NET-1)", "RFC 5737", "False"},
	{netip.MustParsePrefix("192.31.196.0/24"), "AS112-v4", "RFC 7535", "True"},
	{netip.MustParsePrefix("192.52.193.0/24"), "AMT", "RFC 7450", "True"},
	{netip.MustParsePrefix("192.88.99.0/24"), "Deprecated (6to4 Relay Anycast)", "RFC 7526", ""},
	{netip.MustParsePrefix("192.88.99.2/32"), "6a44-relay anycast address", "RFC 6751", "False"},
	{netip.MustParsePrefix("192.168.0.0/16"), "Private-Use", "RFC 1918", "False"},
	{netip.MustParsePrefix("192.175.48.0/24"), "Direct Delegation AS112 Service", "RFC 7534", "True"},
	{netip.MustParsePrefix("198.18.0.0/15"), "Benchmarking", "RFC 2544", "False"},
	{netip.MustParsePrefix("198.51.100.0/24"), "Documentation (TEST-NET-2)", "RFC 5737", "False"},
	{netip.MustParsePrefix("203.0.113.0/24"), "Documentation (TEST-NET-3)", "RFC 5737", "False"},
	{netip.MustParsePrefix("240.0.0.0/4"), "Reserved", "RFC 1112", "False"},
	{netip.MustParsePrefix("255.255.255.255/32"), "Limited Broadcast", "RFC 919", "False"},

	{netip.MustParsePrefix("::1/128"), "Loopback Address", "RFC 4291", "False"},
	{netip.MustParsePrefix("::/128"), "Unspecified Address", "RFC 4291", "False"},
	{netip.MustParsePrefix("::ffff:0:0/96"), "IPv4-mapped Address", "RFC 4291", "False"},
	{netip.MustParsePrefix("64:ff9b::/96"), "IPv4-IPv6 Translat.", "RFC 6052", "True"},
	{netip.MustParsePrefix("64:ff9b:1::/48"), "IPv4-IPv6 Translat.", "RFC 8215", "False"},
	{netip.MustParsePrefix("100::/64"), "Discard-Only Address Block", "RFC 6666", "False"},
	{netip.MustParsePrefix("100:0:0:1::/64"), "Dummy IPv6 Prefix", "RFC 9780", "False"},
	{netip.MustParsePrefix("2001::/23"), "IETF Protocol Assignments", "RFC 2928", "False"},
	{netip.MustParsePrefix("2001::/32"), "TEREDO", "RFC 4380", "N/A"},
	{netip.MustParsePrefix("2001:1::1/128"), "Port Control Protocol Anycast", "RFC 7723", "True"},
	{netip.MustParsePrefix("2001:1::2/128"), "Traversal Using Relays around NAT Anycast", "RFC 8155", "True"},
	{netip.MustParsePrefix("2001:1::3/128"), "DNS-SD Service Registration Protocol Anycast", "RFC 9665", "True"},
	{netip.MustParsePrefix("2001:2::/48"), "Benchmarking", "RFC 5180", "False"},
	{netip.MustParsePrefix("2001:3::/32"), "AMT", "RFC 7450", "True"},
	{netip.MustParsePrefix("2001:4:112::/48"), "AS112-v6", "RFC 7535", "True"},
	{netip.MustParsePrefix("2001:10::/28"), "Deprecated (previously ORCHID)", "RFC 4843", ""},
	{netip.MustParsePrefix("2001:20::/28"), "ORCHIDv2", "RFC 7343", "True"},
	{netip.MustParsePrefix("2001:30::/28"), "Drone Remote ID Protocol Entity Tags (DETs) Prefix", "RFC 9374", "True"},
	{netip.MustParsePrefix("2001:db8::/32"), "Documentation", "RFC 3849", "False"},
	{netip.MustParsePrefix("2002::/16"), "6to4", "RFC 3056", "N/A"},
	{netip.MustParsePrefix("2620:4f:8000::/48"), "Direct Delegation AS112 Service", "RFC 7534", "True"},
	{netip.MustParsePrefix("3fff::/20"), "Documentation", "RFC 9637", "False"},
	{netip.MustParsePrefix("5f00::/16"), "Segment Routing (SRv6) SIDs", "RFC 9602", "False"},
	{netip.MustParsePrefix("fc00::/7"), "Unique-Local", "RFC 4193", "False"},
	{netip.MustParsePrefix("fe80::/10"), "Link-Local Unicast", "RFC 4291", "False"},
}

var (
	multicast4     = special{netip.MustParsePrefix("224.0.0.0/4"), "Multicast", "RFC 5771", "False"}
	multicast6     = special{netip.MustParsePrefix("ff00::/8"), "Multicast", "RFC 4291", "False"}
	globalUnicast6 = netip.MustParsePrefix("2000::/3")
	nat64          = netip.MustParsePrefix("64:ff9b::/96")
)

func documentation(s special) bool { return strings.HasPrefix(s.name, "Documentation") }

func lookupSpecial(a netip.Addr) (special, bool) {
	var best special
	found := false
	for _, s := range specialPurpose {
		if s.prefix.Contains(a) && (!found || s.prefix.Bits() > best.prefix.Bits()) {
			best, found = s, true
		}
	}
	return best, found
}

func invalidTarget(input, why string) error {
	return fmt.Errorf("%w: %q %s", ErrInvalidTarget, input, why)
}

func ipTarget(in netip.Addr) (target, error) {
	if !in.IsValid() {
		return target{}, fmt.Errorf("%w: the netip.Addr is the zero value; parse the address first", ErrInvalidTarget)
	}
	text := in.String()
	if in.Zone() != "" {
		return target{}, invalidTarget(text, "has a zone; zones scope link-local addresses, which no list covers")
	}
	a := in
	switch {
	case a.Is4In6():
		a = a.Unmap()
	case a.Is6() && nat64.Contains(a):
		b := a.As16()
		a = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if s, ok := lookupSpecial(a); ok && s.global == "False" && !documentation(s) {
		return target{}, invalidTarget(text, fmt.Sprintf("is in %s (%s, %s), which is not globally reachable, so no list can say anything about it; check the public address your mail leaves from", s.prefix, s.name, s.rfc))
	}
	if a.Is4() {
		if multicast4.prefix.Contains(a) {
			return target{}, invalidTarget(text, "is a multicast address (224.0.0.0/4); check a unicast sending address")
		}
		return target{typ: TargetIPv4, text: a.String(), label: reverseIPv4(a)}, nil
	}
	if multicast6.prefix.Contains(a) {
		return target{}, invalidTarget(text, "is a multicast address (ff00::/8); check a unicast sending address")
	}
	if !globalUnicast6.Contains(a) {
		return target{}, invalidTarget(text, "is outside 2000::/3, the only IPv6 space IANA allocates for global unicast")
	}
	return target{typ: TargetIPv6, text: a.String(), label: reverseIPv6(a)}, nil
}

func reverseIPv4(a netip.Addr) string {
	b := a.As4()
	return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
}

func reverseIPv6(a netip.Addr) string {
	const hex = "0123456789abcdef"
	b := a.As16()
	out := make([]byte, 0, 63)
	for i := len(b) - 1; i >= 0; i-- {
		if len(out) > 0 {
			out = append(out, '.')
		}
		out = append(out, hex[b[i]&0x0f], '.', hex[b[i]>>4])
	}
	return string(out)
}

var privateTLDs = map[string]string{
	"local":     "is a multicast DNS name (.local, RFC 6762) that exists only on a local network",
	"localhost": "is a loopback name (.localhost, RFC 6761)",
	"internal":  "is under .internal, reserved for private networks (ICANN resolution 2024.07.29.06)",
	"alt":       "is under .alt, reserved for names outside the DNS (RFC 9476)",
	"onion":     "is a Tor onion name (RFC 7686), which must not be sent to DNS",
	"arpa":      "is under .arpa, the infrastructure domain (RFC 3172), which holds no mail domains",
}

func domainTarget(input string) (target, error) {
	name, err := normalizeDomain(input)
	if err != nil {
		return target{}, err
	}
	return target{typ: TargetDomain, text: name, label: name}, nil
}

func normalizeDomain(input string) (string, error) {
	if input == "" {
		return "", fmt.Errorf("%w: the domain is empty", ErrInvalidTarget)
	}
	if !utf8.ValidString(input) {
		return "", invalidTarget(input, "is not valid UTF-8")
	}
	if strings.ContainsFunc(input, unicode.IsSpace) {
		return "", invalidTarget(input, "contains whitespace")
	}
	if strings.HasPrefix(input, "[") {
		return "", invalidTarget(input, "is an address literal; pass the address to CheckIP")
	}
	name := strings.TrimSuffix(input, ".")
	if _, err := netip.ParseAddr(name); err == nil {
		return "", invalidTarget(input, "is an IP address; use CheckIP, because domain lists answer IP queries with an error code")
	}
	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil {
		return "", invalidTarget(input, fmt.Sprintf("is not a valid host name (IDNA2008, UTS #46): %v", err))
	}
	if again, err := idna.Lookup.ToASCII(ascii); err != nil || again != ascii {
		return "", invalidTarget(input, fmt.Sprintf("encodes to %q, which is not a valid host name (IDNA2008, UTS #46)", ascii))
	}
	if len(ascii) > 253 {
		return "", invalidTarget(input, fmt.Sprintf("is %d octets long; a domain name has at most 253", len(ascii)))
	}
	labels := strings.Split(ascii, ".")
	for _, l := range labels {
		if l == "" {
			return "", invalidTarget(input, "has an empty label")
		}
		if len(l) > 63 {
			return "", invalidTarget(input, fmt.Sprintf("has a %d-octet label; a label has at most 63", len(l)))
		}
	}
	if len(labels) < 2 {
		return "", invalidTarget(input, "is a single label, which is not a public domain; pass the fully qualified name")
	}
	tld := labels[len(labels)-1]
	if strings.Trim(tld, "0123456789") == "" {
		return "", invalidTarget(input, "has an all-numeric top-level label, which no domain has")
	}
	if why, ok := privateTLDs[tld]; ok {
		return "", invalidTarget(input, why)
	}
	return ascii, nil
}
