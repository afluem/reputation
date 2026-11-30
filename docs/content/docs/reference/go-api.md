---
title: Go API
weight: 3
description: The exported functions, types and errors of package reputation.
---

The package documentation, with runnable examples, is on
[pkg.go.dev](https://pkg.go.dev/github.com/afluem/reputation). This page is
a summary.

## Functions and methods

| Function | Returns |
|---|---|
| `New(cfg Config) (*Checker, error)` | a validated, immutable checker, safe for concurrent use |
| `Checker.CheckIP(ctx, addr netip.Addr) (*Report, error)` | one result per provider for an IPv4 or IPv6 address |
| `Checker.CheckDomain(ctx, name string) (*Report, error)` | one result per provider for a domain or host name |
| `SpamhausZEN()`, `SpamhausZENDQS(key)` | Spamhaus ZEN, public mirror or Data Query Service |
| `SpamhausDBL()`, `SpamhausDBLDQS(key)` | Spamhaus DBL, public mirror or Data Query Service |
| `SpamCop()` | the SpamCop Blocking List |
| `PSBL()`, `Mailspike()` | the Passive Spam Block List and Mailspike's blocklist |
| `SpamEatingMonkey()`, `SpamEatingMonkeyIPv6()` | Spam Eating Monkey's SEM-BLACK and SEM-IPV6BL lists |
| `NordSpam()`, `NordSpamDBL()` | NordSpam's IP and domain blocklists |
| `SURBL()` | SURBL's combined list of domains found in message links |
| `Nameservers.LookupA(ctx, name)` | the package's DNS client, as a `Resolver` |

## Config

| Field | Zero value |
|---|---|
| `Providers []Provider` | required, at least one |
| `Resolver Resolver` | `Nameservers` from `/etc/resolv.conf`, read by `New` |
| `Timeout time.Duration` | `DefaultTimeout`, 5 s, for one provider's two lookups |
| `Concurrency int` | `DefaultConcurrency`, 8 providers at once per check |

## Errors

| Error | Returned by | Meaning |
|---|---|---|
| `ErrInvalidConfig` | `New` | a field or a provider is invalid; the message names the rule |
| `ErrInvalidTarget` | `CheckIP`, `CheckDomain` | the target cannot be checked; no query was sent |
| the context's error | `CheckIP`, `CheckDomain` | ctx ended; the report holds the results so far |
| `ErrMalformedResponse` | a `Resolver` | a reply that cannot be parsed; reported as `dns_malformed` |

Compare with `errors.Is`. `New` also fails, without `ErrInvalidConfig`,
when `Resolver` is nil and `/etc/resolv.conf` gives no nameserver.

## Types

- `Report`: `Target`, `Type`, `Start`, `Duration`, `Results`; `Listed()`,
  `Complete()`, `String()`.
- `Result`: `Provider`, `Zone`, `Status`, `Reason`, `Err`, `Query`,
  `Test`, `Answers`, `Remediation`, `Duration`; `Categories()`, `String()`.
- `Lookup`: `Name`, `Response`. `Response`: `Server`, `RCode`, `Addrs`,
  `CNAMEs`, `SOA`, `TTL`, `ExtendedErrors`.
- `Answer`: `Addr`, `Category`, `Error`, `Meaning`; `Kind()`.
- `Provider`: `Name`, `Zone`, `Key`, `KeyRequired`, `IPv4`, `IPv6`,
  `Domains`, `Codes`, `Bitmask`, `Tests`, `Remediation`, `Documentation`. `Code`:
  `Addr`, `Last`, `Category`, `Error`, `Meaning`. `TestEntries`: the listed
  and unlisted entry for each target type.
- `Resolver`: the interface with `LookupA`. `Nameservers`: a `[]string` of
  IP addresses with optional ports.
- `Status`, `Reason`, `TargetType`: string types whose constant values are
  also their JSON form. `RCode`: a DNS response code, `String()` gives the
  mnemonic. `ExtendedError`: `Code`, `Text`; `Name()`.

The API may change before v1.0.
