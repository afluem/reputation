---
title: Security
weight: 3
description: How to report a vulnerability and what is in scope.
---

Please report vulnerabilities privately: open the repository's Security
tab on GitHub and choose Report a vulnerability. A private report lets a
fix ship before the details are public.

In scope:

- a panic, or unbounded memory, CPU or goroutine use, on any DNS reply or
  input;
- a result of `listed` or `not_listed` that the documented rules do not
  support, such as a refusal code or a DNS failure read as either;
- a query to a list that was not configured, a name other than the target
  and one test entry per list per check, or a name sent again after a
  reply other than a truncated one;
- a network call other than the configured DNS queries, a file read other
  than `/etc/resolv.conf`, or a log write;
- a provider key in a returned name, message or JSON field.

Escaping Extended DNS Error text before printing it, and protecting
reports that name your infrastructure, are the caller's responsibility.

The full policy is in
[SECURITY.md](https://github.com/afluem/reputation/blob/main/.github/SECURITY.md).
