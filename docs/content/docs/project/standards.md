---
title: Standards
weight: 1
description: The specifications and registries reputation follows, and the places where it departs from them.
---

Status checked on rfc-editor.org and iana.org on 2026-11-29.

| Specification | Used for | Notes |
|---|---|---|
| RFC 5782 sections 2.1, 2.4, 3 | query names for IPv4 (reversed octets), IPv6 (32 reversed nibbles) and domains | Informational (IRTF); one editorial erratum |
| RFC 5782 section 2.3 | sublists as several A records or as bits of the last octet | bits are decoded per provider (`Provider.Bitmask`), with documented error values matched first; "there is no widely used convention for mapping sublist names to bits or values" |
| RFC 5782 section 5 | the test entries 127.0.0.2, 127.0.0.1, ::ffff:7f00:2, ::ffff:7f00:1, `test`, `invalid` | queried after every answer |
| RFC 6471 section 3.3 | a list whose 127.0.0.2 is NXDOMAIN, or that answers outside 127.0.0.0/8, is non-functional; one that lists 127.0.0.1 lists the world | |
| RFC 1035, RFC 2181 | names of at most 253 octets, labels of at most 63 | longer queries are `unsupported` |
| RFC 2308 | NXDOMAIN and NODATA as negative answers; negative TTL from the SOA | |
| RFC 9520 | SERVFAIL, REFUSED and timeouts are resolution failures | always `error` |
| RFC 6891, RFC 8914 | EDNS0 with a 1232-byte payload; Extended DNS Errors | EDE only lowers confidence, as RFC 8914 section 6 requires |
| RFC 7766 section 5 | TCP after a truncated UDP reply | |
| IANA IPv4 and IPv6 Special-Purpose Address Registries, 2025-10-09 | refusing addresses that are not globally reachable | the table is tested against the registry XML |
| RFC 4291 section 2.5.5.2, RFC 6052 section 3.1 | IPv4-mapped and NAT64 addresses checked as IPv4 | |
| RFC 5890 to 5893, UTS #46 | IDNA2008, non-transitional, through `golang.org/x/net/idna` | |
| RFC 6761, 6762, 7686, 9476, 3172; ICANN resolution 2024.07.29.06 | refusing `.localhost`, `.local`, `.onion`, `.alt`, `.arpa`, `.internal` | |

## Where reputation departs from the text

- RFC 5782 section 6 says "A client MUST interpret any returned A record as
  meaning that an address or domain is listed". reputation reports only
  documented listing codes as `listed`: lists publish refusal codes inside
  127.0.0.0/8 (Spamhaus 127.255.255.254), and RFC 6471 section 3.3 treats
  answers outside it as a broken list.
- RFC 5782 says clients "SHOULD periodically check appropriate test
  entries". reputation checks one after every answer, because blocked
  resolvers answer NXDOMAIN for the test entry too and the state changes
  within minutes.
- A negative answer whose SOA does not own the query name, such as the
  root zone's, is reported as `unknown` (`filtered`): the resolver made it
  up. A negative answer without an SOA is accepted; the test entry decides.
- Domains with underscore labels are refused, following IDNA2008, although
  DNS allows them.

## Not implemented

TXT records (RFC 5782 section 2.1, optional for clients), DNS over TLS or
HTTPS (possible through a custom `Resolver`), and DNSSEC validation.
