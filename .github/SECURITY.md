# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the
repository's **Security** tab and choose **Report a vulnerability**. A
private report lets a fix ship before the details are public.

Include the module version, the DNS reply or input that triggers the
problem, and what it causes.

This is a volunteer project with no guaranteed response time. Reports are
handled as soon as a maintainer can, and fixes are released before details
are published.

## Supported versions

Only the latest release receives fixes.

## Scope

reputation treats every DNS reply and every target as untrusted input. In
scope:

- a panic, or unbounded memory, CPU or goroutine use, on any reply or
  input;
- `StatusListed` or `StatusNotListed` for an answer the documented rules do
  not support, such as a timeout, an error response code, a refusal code
  or an undocumented code;
- a query to a provider that was not configured, a name other than the
  target and one test entry per provider per check, or a name sent again
  after a reply other than a truncated one;
- any network traffic other than the configured DNS queries, a file read
  other than `/etc/resolv.conf`, or a log write by the package;
- a provider key in a name, message, response or JSON field the package
  returns.

Escaping Extended DNS Error text before it reaches logs or terminals, and
protecting reports that name your infrastructure or customers, are the
responsibility of the application that uses reputation.
