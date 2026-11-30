---
title: Reading a report
weight: 1
description: The five statuses, reasons, answers and the DNS evidence in each result.
---

A report for 203.0.113.7 against Spamhaus ZEN and SpamCop, where ZEN lists
the address and the resolver failed for SpamCop, as JSON:

```json
{
  "target": "203.0.113.7",
  "type": "ipv4",
  "start": "2026-11-29T21:56:52.421484-03:00",
  "duration_ms": 12.4,
  "complete": false,
  "results": [
    {
      "provider": "spamhaus-zen",
      "zone": "zen.spamhaus.org",
      "status": "listed",
      "reason": null,
      "error": null,
      "query": {
        "name": "7.113.0.203.zen.spamhaus.org.",
        "response": {
          "server": "192.0.2.53:53", "rcode": "NOERROR",
          "addrs": ["127.0.0.2", "127.0.0.9"], "cnames": [], "soa": null,
          "ttl_s": 60, "extended_errors": []
        }
      },
      "test": {
        "name": "1.0.0.127.zen.spamhaus.org.",
        "response": {
          "server": "192.0.2.53:53", "rcode": "NXDOMAIN",
          "addrs": [], "cnames": [], "soa": "zen.spamhaus.org.",
          "ttl_s": 10, "extended_errors": []
        }
      },
      "answers": [
        { "addr": "127.0.0.2", "kind": "listing", "category": "sbl", "error": null,
          "meaning": "Listed in the SBL, the Spamhaus Block List." },
        { "addr": "127.0.0.9", "kind": "listing", "category": "drop", "error": null,
          "meaning": "Listed in DROP or eDROP, returned together with 127.0.0.2." }
      ],
      "remediation": "https://check.spamhaus.org/query/ip/203.0.113.7",
      "duration_ms": 6.1
    },
    {
      "provider": "spamcop",
      "zone": "bl.spamcop.net",
      "status": "error",
      "reason": "dns_servfail",
      "error": "the resolver answered SERVFAIL with EDE 22 (No Reachable Authority)",
      "query": {
        "name": "7.113.0.203.bl.spamcop.net.",
        "response": {
          "server": "192.0.2.53:53", "rcode": "SERVFAIL",
          "addrs": [], "cnames": [], "soa": null, "ttl_s": 0,
          "extended_errors": [{ "code": 22, "name": "No Reachable Authority", "text": "no reachable authority" }]
        }
      },
      "test": null,
      "answers": [],
      "remediation": null,
      "duration_ms": 4.0
    }
  ]
}
```

The field names are listed in [JSON](../../reference/json/). They are not a
versioned contract before v1.0.

## Statuses

| Status | The list... | Observation about the target? |
|---|---|---|
| `listed` | answered a documented listing code, and its never-listed test entry was not listed | yes |
| `not_listed` | answered NXDOMAIN or no A records, and its always-listed test entry was listed | yes, for this list only |
| `unknown` | answered, but the answer cannot be trusted or interpreted | no |
| `error` | gave no usable answer: timeout, DNS error, or a documented refusal code | no |
| `unsupported` | was not queried: it does not list this type of target, or the name is too long | no |

Each of the last three carries a `reason` and an `error` sentence. The
[Reasons](../../reference/reasons/) page lists every reason and what to do.

## Reading a report

- `Report.Listed()` returns the listed results. Each has `Categories()`,
  such as `["sbl", "drop"]`, the meaning of each code in `Answers`, and the
  list's `Remediation` URL. On other statuses `Categories()` is nil, and
  `Answers` only records what the list answered.
- `Report.Complete()` is true when every list that covers the target's type
  answered `listed` or `not_listed`, and at least one did. A domain list
  that is `unsupported` for an IP address does not count against it. "No
  listing and complete" is the strongest positive statement the library
  makes, and it covers only the lists you queried.
- `unknown` and `error` are not clean. Treat them as "this list did not
  answer", and fix the cause the reason names.

## Answers

Every A record is kept, sorted, and interpreted with the provider's
documented codes. An answer can hold several listings at once (Spamhaus ZEN
returns SBL, XBL and PBL together). A code the provider does not document
is shown with kind `undocumented`; alone, it makes the result `unknown`. An
error code, such as Spamhaus's 127.255.255.254, makes the result `error`
even next to a listing code, and an A record outside 127.0.0.0/8 makes it
`error` with `unexpected_answer`.

## Errors returned by CheckIP and CheckDomain

The returned error is non-nil in two cases only:

- the target cannot be checked: the error wraps `ErrInvalidTarget`, the
  report is nil and no query was sent;
- the context ended before every list answered: the report holds every
  result, the unfinished ones with `error` and `canceled`, and the error
  wraps the context's cause.

A list or resolver that fails, including by timing out, is a result.
