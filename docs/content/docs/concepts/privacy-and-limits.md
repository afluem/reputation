---
title: Privacy and limits
weight: 3
description: What a check discloses and to whom, which targets are refused, and what the package never does.
---

## What a query discloses

Every query puts the target in the query name, in clear text:
`7.113.0.203.zen.spamhaus.org.` for 203.0.113.7, `mail.example.com.dbl.spamhaus.org.`
for a domain. The recursive resolver sees it with your host's address, the
list operator sees it with the resolver's address, and anyone on the path
of unencrypted DNS sees both (RFC 9076 section 4.2). Checking a customer's
hostname or an internal name tells all of them that you looked.

A key for a keyed service (`SpamhausZENDQS`, `SpamhausDBLDQS`) is part of
every query name and is visible to the same parties. reputation shows it
as `<key>` in every name and message it returns, so reports and logs can be
shared.

## Targets that are refused

`CheckIP` refuses, with `ErrInvalidTarget` and no query, the addresses the
IANA special-purpose registries (revision 2025-10-09) mark as not globally
reachable: private, shared (CGNAT), loopback, link-local, benchmarking,
reserved and broadcast space, multicast, and IPv6 outside 2000::/3. No list
can say anything useful about them, and a server's private address is not
the address its mail comes from. The documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, 3fff::/20) are accepted so
examples work. IPv4-mapped and NAT64 (64:ff9b::/96) addresses are checked
as the IPv4 address they carry.

`CheckDomain` refuses single-label names and names under `.local`,
`.localhost`, `.internal`, `.alt`, `.onion` and `.arpa`, which exist only on
private networks or outside the DNS. It cannot know your other private
namespaces, such as `corp.` or `lan.`; do not pass them.

## What the package never does

- send telemetry, write logs, or start background work;
- request remediation URLs or any other HTTP resource;
- download provider definitions: they are compiled in, with their sources;
- read files, except `/etc/resolv.conf` in `New` when `Config.Resolver` is
  nil;
- query a list you did not configure, or ask a list about anything but the
  target and one test entry per check;
- send a name again after a reply, except once over TCP when the reply
  was truncated. A query that gets no reply goes to the next nameserver,
  for two rounds at most, within the timeout; the test entry goes to the
  nameserver that answered the target.

## Limits

- `Config.Concurrency` (default 8) bounds how many lists one check queries
  at once. Concurrent checks are independent; bound them in your code.
- `Config.Timeout` (default 5 s) bounds one list's two lookups.
- TXT records are not queried, bitmask lists (SURBL, URIBL) are not
  decoded, and domains are not reduced to their registered domain.
- Responses are parsed in full or rejected. Text from the network (Extended
  DNS Error text) is kept as sent; escape it before printing it to a
  terminal.
