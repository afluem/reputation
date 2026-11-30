---
title: Monitor sending IPs and domains
weight: 2
description: A scheduled check that alerts on listings and on lists that stopped answering, without mistaking one for the other.
---

A monitor runs the same check on a schedule and needs three outcomes, not
two: a listing to act on, a confirmed absence, and "we could not tell".

```go
checker, err := reputation.New(reputation.Config{
	Providers: []reputation.Provider{reputation.SpamhausZEN(), reputation.SpamCop()},
	Resolver:  reputation.Nameservers{"127.0.0.1"},
	Timeout:   3 * time.Second,
})
if err != nil {
	log.Fatal(err)
}

for _, addr := range sendingIPs {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	report, err := checker.CheckIP(ctx, addr)
	cancel()
	if errors.Is(err, reputation.ErrInvalidTarget) {
		log.Printf("configuration: %v", err) // a private address in the inventory
		continue
	}
	// a context error still comes with a report holding the finished results
	for _, res := range report.Listed() {
		alert("listed", addr, res.Provider, res.Categories(), res.Remediation)
	}
	for _, res := range report.Results {
		if res.Status == reputation.StatusUnknown || res.Status == reputation.StatusError {
			warn("no answer", addr, res.Provider, res.Reason, res.Err)
		}
	}
}
```

## What to alert on

| Result | Meaning | Suggested action |
|---|---|---|
| `listed` | the list reports the target | page or ticket, with `Remediation` and the categories |
| `not_listed` on every list that covers the target, `Complete()` true | no listing observed on these lists | none |
| `error` `access_denied` or `rate_limited` | the list refuses this resolver | fix the resolver; this is configuration, not reputation |
| `unknown` `unverified` | the test entry was not answered correctly | the resolver is probably blocked, or the list is down |
| `error` `dns_timeout`, `dns_servfail` | transient DNS trouble | warn after repeated failures |
| `error` `unexpected_answer` | the list answered outside 127.0.0.0/8 | stop trusting the list; check its domain |

Keep the warnings for "no answer" separate from the listing alerts. The
first is an operations problem in your DNS path; the second is a
reputation problem with your senders.

## Volume

Each check asks each list about two names, and the second one, the test
entry, is the same for every target, so your resolver caches it. A name is
sent again only when no reply arrives. Lists publish volume
limits in their terms (see [Providers](../../reference/providers/)), and a
local caching resolver keeps a monitor of a few hundred addresses well
inside them. Do not retry a check in a tight loop: a timeout already
waited the full `Timeout`.

## In CI

`CheckIP` and `CheckDomain` make network queries. Do not call them from
unit tests; implement `Resolver` with fixtures instead, as the package's
own examples do. A pipeline step that checks real sending IPs belongs in a
scheduled job with its own resolver, not in every build.
