---
title: Quickstart
weight: 2
description: Install reputation, check an IP address and a domain, and read the result.
---

{{% steps %}}

### Install

```bash
go get github.com/afluem/reputation
```

Go 1.26 or later. The only dependency is `golang.org/x/net`, for DNS
messages and IDNA.

### Choose the lists

No list is enabled by default. Pick the ones whose usage terms you meet;
[Providers](../reference/providers/) lists each one's terms.

```go
checker, err := reputation.New(reputation.Config{
	Providers: []reputation.Provider{
		reputation.SpamhausZEN(),
		reputation.SpamhausDBL(),
		reputation.SpamCop(),
	},
})
if err != nil {
	return err // invalid configuration, or no resolver in /etc/resolv.conf
}
```

Without `Resolver`, queries go to the nameservers in `/etc/resolv.conf`.
Lists refuse many public and cloud resolvers; see
[Choosing a resolver](../guides/choosing-a-resolver/).

### Check an address

```go
report, err := checker.CheckIP(ctx, netip.MustParseAddr("192.0.2.10"))
if err != nil {
	return err // the address cannot be checked, or ctx ended
}
fmt.Println(report)
```

```
192.0.2.10 (ipv4)
  spamhaus-zen not_listed
  spamhaus-dbl unsupported unsupported_target: spamhaus-dbl does not list IPv4 addresses
  spamcop not_listed
```

`err` is set only for an address no list can describe (private, loopback,
CGNAT and similar, wrapped in `ErrInvalidTarget`) or when `ctx` ends.
Timeouts, DNS failures and refusals are results.

### Check a domain

```go
report, err := checker.CheckDomain(ctx, "mail.example.com")
```

The name is lowercased, its trailing dot removed and an internationalized
name converted to ASCII; it is not reduced to its registered domain.

### Act on the statuses

```go
for _, res := range report.Results {
	switch res.Status {
	case reputation.StatusListed:
		fmt.Println(res.Provider, res.Categories(), res.Remediation)
	case reputation.StatusNotListed:
		// this list does not report the target
	default:
		fmt.Println(res.Provider, res.Reason, res.Err) // no answer from this list
	}
}
if len(report.Listed()) == 0 && !report.Complete() {
	// no listing observed, but some lists that cover IPs did not answer:
	// not a clean result
}
```

See [Reading a report](../concepts/reading-a-report/).

{{% /steps %}}
