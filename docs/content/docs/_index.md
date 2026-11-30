---
title: Introduction
weight: 1
description: What reputation checks, what it returns, and what a result does not mean.
---

DNS-based reputation lists (DNSBLs for IP addresses, domain blocklists for
names) answer one question each: is this address or domain on the list?
They answer through ordinary DNS (RFC 5782), which makes them easy to
query and easy to misread. A DNS failure, a refusal code or a resolver that
the list blocks all look, to naive code, like "not listed" or "listed".

reputation queries the lists you choose and returns, for each one:

| Question | Field |
|---|---|
| What does the answer support? | `Status`: `listed`, `not_listed`, `unknown`, `error`, `unsupported` |
| Why is there no definitive answer? | `Reason`, such as `dns_timeout`, `access_denied` or `unverified`, and `Err` in one sentence |
| What did the list say? | `Answers`: each A record with the operator's meaning |
| What did DNS say? | `Query` and `Test`: query names, response codes, records, SOA, TTL, Extended DNS Errors |
| Where can the operator investigate? | `Remediation`: the list's lookup and removal page |

`Report.Complete()` says whether every list that covers the target's type
gave a definitive answer. There is no overall "clean" flag.

## Who it is for

People who build sending platforms, MTAs, monitoring and incident tooling,
and need to know which lists report an IP or domain, with evidence they can
show.

## What a result does not mean

> [!NOTE]
> A listing is one operator's signal under its own policy. A target that no list reports can still be rejected, and a listed one can still be delivered.

reputation does not score reputation, send mail, test inbox placement,
request delisting or follow remediation links. It queries DNS and nothing
else, and only the lists you name.

{{< cards >}}
  {{< card link="quickstart" title="Quickstart" icon="lightning-bolt" subtitle="Check an address and a domain." >}}
  {{< card link="concepts/test-entries" title="Test entries" icon="academic-cap" subtitle="How every answer is confirmed." >}}
{{< /cards >}}
