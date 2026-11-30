---
title: Comparison
weight: 2
description: How other DNSBL libraries and mail servers read refusal codes, DNS failures and lapsed lists, checked against their source.
---

Checked against source code on 2026-11-29.

| Implementation | Spamhaus 127.255.255.254 | Answer outside 127.0.0.0/8 | SERVFAIL, REFUSED, timeout | Rooted query names |
|---|---|---|---|---|
| reputation | `error`, `access_denied` | `error`, `unexpected_answer` | `error`, with the reason | yes |
| mrichman/godnsbl | not listed, no error | not listed | an error flag, also set on NXDOMAIN | no |
| mox `dnsbl` | listed | listed | temporary error | yes |
| maddy `check.dnsbl` (default filter) | not listed | not listed | rejects mail with 451 or 554 | no |
| rspamd | zero-weight diagnostic symbol | listed when the rule has no code map | zero-weight `_FAIL` symbol | yes |
| SpamAssassin | 0.001-score rule and a pause | discarded | no hit | yes |
| Postfix, no reply filter | listed | listed | not listed, logged | search list disabled |
| Exim, no filter | listed | discarded | not listed by default | no |

No Go library found keeps refusals apart from listings, negative answers
and DNS failures, or confirms a negative answer with a test entry; rspamd
and SpamAssassin keep the per-list codes in their configuration, which is
the model reputation follows. If you run rspamd or SpamAssassin already,
they cover this inside the mail flow. reputation is for Go programs that
need the answer, and its evidence, as data.
