---
title: Choose a resolver
weight: 1
description: Why checks through public and cloud resolvers end as unknown or access_denied, and how to get definitive answers.
---

The lists decide who may query them by the address of the resolver that
reaches them, not by yours.

- Spamhaus serves its public mirrors only to queries from a resolver "run
  on your own network", and names Amazon, Quad9, Google and Cloudflare as
  the most common reason a list "blocks nothing at all"
  ([fair use policy](https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/),
  [FAQ](https://www.spamhaus.org/faqs/dnsbl-usage/)). Blocked resolvers get
  127.255.255.254 or NXDOMAIN.
- Barracuda asks operators to register their resolver addresses; URIBL
  answers blocked resolvers with 127.0.0.1 or NXDOMAIN.

Through such a resolver, reputation reports `error` with `access_denied`
(the refusal code) or `unknown` with `unverified` (NXDOMAIN, caught by the
test entry), never `not_listed`.

## Run a recursive resolver next to the checker

A local recursive resolver, such as Unbound, queries the lists' servers
from your own address and caches the answers, including the test entries.

```go
checker, err := reputation.New(reputation.Config{
	Providers: []reputation.Provider{reputation.SpamhausZEN(), reputation.SpamCop()},
	Resolver:  reputation.Nameservers{"127.0.0.1"},
})
```

`Nameservers` takes IP addresses with an optional port; host names are
refused, because resolving them would need DNS. For IPv6 lookups, Spamhaus
recommends disabling QNAME minimisation for its zones, because it can turn
one lookup into up to 33 queries
([Spamhaus](https://www.spamhaus.org/news/article/823/qname-minimization-and-spamhaus-dnsbls)).

## Use a keyed service

Spamhaus's Data Query Service puts a key in every query name and works
through any resolver. It is free on the same terms as the public mirrors
and paid for commercial use.

```go
reputation.SpamhausZENDQS(os.Getenv("SPAMHAUS_DQS_KEY"))
```

`New` fails when the key is empty. A key whose service is disabled gets
127.255.255.250 (`access_denied`) or REFUSED, which resolvers pass on as
SERVFAIL (`dns_servfail`).

## Your own transport

`Config.Resolver` takes any `Resolver`: one method that sends an A query
for a fully qualified name and returns the `Response`. Implement it to use
DNS over TLS to your own resolver, or to answer from fixtures in your
tests. It must not apply a search list, must not send the query again
after a response, and must return when the context is done. Set
`Response.Server`: the test entry goes to the same `Resolver`, and a
result whose answer and test entry name different servers is `unknown`.
