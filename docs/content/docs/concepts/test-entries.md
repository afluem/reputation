---
title: Test entries
weight: 2
description: Why every listing and every negative answer is confirmed with the list's test entries.
---

RFC 5782 section 5 requires every IP list to list 127.0.0.2 and never
127.0.0.1, IPv6 lists to do the same with ::ffff:7f00:2 and ::ffff:7f00:1,
and domain lists to list `test` and never `invalid`. RFC 6471 section 3.3
draws the conclusion: a list whose 127.0.0.2 returns NXDOMAIN is
non-functional, and a list that answers for 127.0.0.1 "has started listing
the world".

reputation applies both rules to every answer:

| First answer | Second query | Result |
|---|---|---|
| NXDOMAIN or no A records | the always-listed entry | `not_listed` if it is listed; otherwise `unknown` with `unverified` |
| a documented listing | the never-listed entry | `listed` if it is not listed; otherwise `unknown` with `unverified` |
| anything else | none | `unknown`, `error` or `unsupported` |

The test entry goes to the nameserver that answered the target, so a
negative answer from a blocked server is never confirmed by a healthy one.
With a custom `Resolver`, a result whose answer and test entry name
different servers in `Response.Server` is `unknown` with `unverified`.

A second query that fails makes the result fail with the same reason, such
as `dns_timeout` or `access_denied`, and the message names the test entry.

## Why

Spamhaus answers NXDOMAIN, "in most cases", to queries that reach it
through Google, Cloudflare and other public resolvers, and the answer 127.255.255.254
to others ([DNSBL usage FAQ](https://www.spamhaus.org/faqs/dnsbl-usage/)).
URIBL documents an NXDOMAIN mode for blocked resolvers. In checks run for
this project on 2026-11-30, the always-listed entry 127.0.0.2 came back
NXDOMAIN from ZEN through an ISP resolver and through 8.8.8.8, and the
verdict changed within minutes. Without the second query, every one of
those checks would have reported a clean address.

The other direction happened in January 2021: the spamcop.net domain
expired, and every lookup under `bl.spamcop.net` answered with a parking
address. reputation reports any answer outside 127.0.0.0/8 as `error`
(`unexpected_answer`); a list that answers 127.0.0.2 for everything is
caught by the never-listed entry.

## Cost

A check asks each list about two names: the target and one test entry. A
name is sent again only when no reply arrives.
The test entry is the same name for every check, so the recursive resolver
usually answers it from its cache (Spamhaus test answers carry a 60-second
TTL, SpamCop's 600 seconds). The library keeps no cache of its own.

## Limits

The test entry is usually answered from the resolver's cache, so it shows
that the path worked within one test-entry TTL: up to 60 seconds for
Spamhaus and 600 seconds for SpamCop. A resolver that was blocked within
that window, or an anycast resolver whose members are blocked unevenly,
can still return a negative answer that the cached test entry seems to
confirm. Run a recursive resolver of your own for answers that do not
depend on that. `Result.Test.Response.TTL` shows the cache lifetime of the
test answer.

Each built-in provider's entries are on [Providers](../../reference/providers/).
Spamhaus documents `::ffff:7f00:9` for IPv6 and `dbltest.com` and
`example.com` for the DBL; where a provider documents none, the RFC 5782
entries are used.
