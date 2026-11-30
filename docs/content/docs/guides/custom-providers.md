---
title: Add a list
weight: 3
description: Describe another DNS-based list as a Provider, with its documented codes, refusal codes and test entries.
---

A `Provider` is data: a zone, the target types it takes, and the codes its
operator documents. reputation builds the query names (RFC 5782) and
interprets the answers the same way for every list, and `New` validates
the whole definition before the first query.

```go
list := reputation.Provider{
	Name: "example-dnsbl",
	Zone: "dnsbl.example.org",
	IPv4: true,
	Codes: []reputation.Code{
		{Addr: netip.MustParseAddr("127.0.0.2"), Category: "spam", Meaning: "Sent spam to our traps."},
		{Addr: netip.MustParseAddr("127.0.0.3"), Category: "dynamic", Meaning: "Dynamic address space."},
		{Addr: netip.MustParseAddr("127.0.0.255"), Error: reputation.ReasonRateLimited, Meaning: "Over the free query limit."},
	},
	Remediation:   "https://dnsbl.example.org/lookup?ip={target}",
	Documentation: "https://dnsbl.example.org/usage",
}
checker, err := reputation.New(reputation.Config{Providers: []reputation.Provider{list}})
```

## The rules New enforces

- `Name`: lowercase letters, digits and hyphens, unique in the checker.
- `Zone`: two or more DNS labels, short enough for the longest query
  (237 octets for IPv4, 189 for IPv6, with the key).
- `Codes`: every value in 127.0.0.0/8; each code is a listing
  (`Category`) or an operational error (`Error`, one of
  `ReasonAccessDenied`, `ReasonRateLimited`, `ReasonProviderError`), never
  both; at least one listing; no code hidden by an earlier one. `Last`
  makes a range, matched after the exact codes before it.
- `Bitmask`: for a list that answers one A record whose last octet sums
  one bit per sublist, as SURBL does. Each listing code is then one bit
  (127.0.0.8, never a range), and error codes are exact values matched
  before the bits; `SURBL()` is the example to copy.
- `Tests`: zero values mean the RFC 5782 entries; set them when the
  operator documents others.
- `Remediation` and `Documentation`: https URLs. `{target}` in
  `Remediation` becomes the checked address or domain.
- `Key` and `KeyRequired`: for a list that wants an access key as the
  first label of the zone, as in `<key>.zone.example`. The key is redacted
  from results.

## Only what the operator documents

Put a code in `Codes` only when the operator's documentation defines it.
An answer with an undocumented code is reported as `unknown`
(`undocumented_code`), which is the honest result when the meaning is not
known. Treating every 127.0.0.0/8 answer as a listing is how refusal codes
end up rejecting mail: Hostkarma uses 127.0.0.1 to mean "whitelisted", and
URIBL uses 127.0.0.1 to mean "query refused".

## What a Provider cannot express yet

- Lists that want the registered domain instead of the full name (URIBL):
  reduce the name before calling `CheckDomain`.
- TXT records, which some lists use for a reason or a URL: they are not
  queried.
