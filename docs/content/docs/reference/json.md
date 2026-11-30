---
title: JSON
weight: 4
description: The fields of a report marshaled with encoding/json.
---

`json.Marshal` on a `Report` gives the fields below. Optional values are
`null`, never absent, and lists are `[]` when empty. An example is on
[Reading a report](../../concepts/reading-a-report/). The format may change
before v1.0.

## Report

| Field | Type | Meaning |
|---|---|---|
| `target` | string | the address or domain as queried |
| `type` | string | `ipv4`, `ipv6` or `domain` |
| `start` | string | RFC 3339 time the check started |
| `duration_ms` | number | how long the check took |
| `complete` | boolean | every list that covers the target's type answered `listed` or `not_listed`, and at least one did |
| `results` | array | one result per provider, in configuration order |

## Result

| Field | Type | Meaning |
|---|---|---|
| `provider` | string | the provider's name |
| `zone` | string | the zone, with any key shown as `<key>` |
| `status` | string | `listed`, `not_listed`, `unknown`, `error`, `unsupported` |
| `reason` | string or null | one of the [reasons](../reasons/), null for `listed` and `not_listed` |
| `error` | string or null | why the status is not definitive |
| `query` | lookup or null | the query for the target; null when none was sent |
| `test` | lookup or null | the test-entry query that confirmed or contradicted it |
| `answers` | array | each A record of `query`, interpreted; evidence only unless `status` is `listed` |
| `remediation` | string or null | the list's lookup and removal page, for `listed` only |
| `duration_ms` | number | how long this provider took |

## Lookup and response

| Field | Type | Meaning |
|---|---|---|
| `name` | string | the query name, fully qualified, key redacted |
| `response` | object or null | null when no usable response arrived |
| `response.server` | string | the nameserver that answered |
| `response.rcode` | string | `NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, ... |
| `response.addrs` | array | A records, in the order received |
| `response.cnames` | array | CNAME targets followed, usually empty |
| `response.soa` | string or null | owner of the SOA in the authority section |
| `response.ttl_s` | number | cache lifetime in seconds; for a negative answer, from the SOA |
| `response.extended_errors` | array | `{code, name, text}` per Extended DNS Error; `name` is null for codes RFC 8914 does not define |

## Answer

| Field | Type | Meaning |
|---|---|---|
| `addr` | string | the A record |
| `kind` | string | `listing`, `error` or `undocumented` |
| `category` | string or null | for a listing, such as `sbl` |
| `error` | string or null | for an error code, its reason |
| `meaning` | string or null | the operator's description; null when undocumented |
