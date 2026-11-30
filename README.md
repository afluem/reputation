<img alt="Afluem" src="https://raw.githubusercontent.com/afluem/design-system/main/packages/brand/assets/mark.svg" width="48" height="48">

# reputation

Understand your email reputation signals without guessing what DNS responses mean.

reputation checks an IP address or a domain against DNS-based reputation
lists (DNSBLs, RFC 5782) and returns one result per list: listed, not
listed, unknown, error or unsupported, with the list's codes, the DNS
response and a test-entry query that confirms the answer. It is a Go
library; its only dependency is `golang.org/x/net`.

[Documentation](https://afluem.github.io/reputation/) |
[Quickstart](https://afluem.github.io/reputation/docs/quickstart/) |
[Providers](https://afluem.github.io/reputation/docs/reference/providers/) |
[Go API](https://pkg.go.dev/github.com/afluem/reputation)

```
203.0.113.7 (ipv4)
  spamhaus-zen listed: sbl, drop (127.0.0.2, 127.0.0.9)
  spamcop not_listed

192.0.2.10 (ipv4), queried through a public resolver
  spamhaus-zen error access_denied: the list answered 127.255.255.254, an error code: Query via a public or open resolver, ...
  spamcop not_listed
```

The first report is from the package's runnable example. The second is
what Spamhaus and SpamCop answered through 1.1.1.1 on 2026-11-30: Spamhaus
refuses public resolvers, and the refusal is reported as an error, not as
a clean result.

## Install

```
go get github.com/afluem/reputation
```

Go 1.26 or later.

## Use

```go
checker, err := reputation.New(reputation.Config{
	Providers: []reputation.Provider{
		reputation.SpamhausZEN(), // IPv4 and IPv6
		reputation.SpamhausDBL(), // domains
		reputation.SpamCop(),     // IPv4
	},
	Resolver: reputation.Nameservers{"127.0.0.1"}, // your own recursive resolver
})
if err != nil {
	return err // invalid configuration
}

report, err := checker.CheckIP(ctx, netip.MustParseAddr("192.0.2.10"))
if err != nil {
	return err // a private or reserved address, or ctx ended
}
for _, res := range report.Results {
	switch res.Status {
	case reputation.StatusListed:
		fmt.Println(res.Provider, res.Categories(), res.Remediation)
	case reputation.StatusNotListed:
	default: // unknown, error, unsupported: this list gave no answer
		fmt.Println(res.Provider, res.Reason, res.Err)
	}
}
fmt.Println("every list that covers IPs answered:", report.Complete())
```

Domains work the same way: `checker.CheckDomain(ctx, "mail.example.com")`.
Results come in provider order, and `json.Marshal(report)` gives the whole
report with its evidence.

## What the statuses mean

- `listed`: the list answered a code its operator documents as a listing,
  and its never-listed test entry (127.0.0.1 for IPv4 lists) was not
  listed.
- `not_listed`: the list answered NXDOMAIN or no A records, and its
  always-listed test entry (127.0.0.2 for IPv4 lists) was listed, through
  the same nameserver. It is about this list only, and says nothing about
  delivery.
- `unknown`: an answer arrived but cannot be trusted, such as an
  undocumented code or a negative answer the test entry did not confirm.
- `error`: no usable answer: a timeout, SERVFAIL, REFUSED, or a refusal code
  such as Spamhaus's 127.255.255.254.
- `unsupported`: not queried, because the list does not take this target.

A timeout, a DNS failure or a refusal is never reported as `listed` or
`not_listed`. A check asks each list about two names, the target and one
test entry; a name is sent again only when no reply arrives. The
`CheckIP` error is set only for an invalid target or an ended context.
Each reason is documented in
[Reasons](https://afluem.github.io/reputation/docs/reference/reasons/).

## Lists and their terms

No list is enabled by default. The built-ins are the lists that the
default configurations of SpamAssassin, rspamd and mail-server
distributions query most, and NordSpam, the one list whose terms allow
free commercial use:

| Function | Targets | Terms in short |
|---|---|---|
| `SpamhausZEN()`, `SpamhausZENDQS(key)` | IPv4, IPv6 | public mirror: non-commercial, own resolver; DQS key: free tier or paid |
| `SpamhausDBL()`, `SpamhausDBLDQS(key)` | domains | as ZEN |
| `SpamCop()` | IPv4 | free |
| `PSBL()` | IPv4 | free for anyone |
| `Mailspike()` | IPv4 | free under 100,000 queries a day |
| `SpamEatingMonkey()`, `SpamEatingMonkeyIPv6()` | IPv4; IPv6 | free, for scoring only |
| `NordSpam()`, `NordSpamDBL()` | IPv4, IPv6; domains | free, commercial use included |
| `SURBL()` | domains in message links | free under 1,000 users or 250,000 messages a day |

Their codes, test entries and full terms are in
[Providers](https://afluem.github.io/reputation/docs/reference/providers/).
The Spamhaus public mirrors are free only for non-commercial use through a
resolver on your own network, and Spamhaus refuses public and cloud
resolvers; through them, results are `error` or `unknown`. A custom list
is a `Provider` value with its documented codes, validated by `New`.

## Privacy

Every query discloses the target to your DNS resolver and to the list
operator, in clear text. The package sends nothing else: no telemetry, no
HTTP (remediation URLs are only strings), no background work, no logs, and
no file reads except `/etc/resolv.conf` when no resolver is configured.
Access keys are shown as `<key>` in every result. Private, loopback,
CGNAT and other non-global addresses, and names under `.local`,
`.internal` and similar, are refused before any query.

## Scope

reputation reports what lists say. It does not score reputation, send
mail, test inbox placement, request delisting, query TXT records, reduce
names to their registered domain (which URIBL needs), or query allow lists
and hash lists. A target that no list reports can still be rejected by a
mailbox provider.

## Project

Pre-release (v0): the API and JSON format may change before v1.0.
[Contributing](.github/CONTRIBUTING.md) | [Security](.github/SECURITY.md) |
[Apache License 2.0](LICENSE)
