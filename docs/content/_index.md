---
title: reputation
layout: hextra-home
description: Check IP addresses and domains against DNS-based reputation lists, with the evidence behind each answer.
---

<section class="af-hero not-prose">
<div>
<span class="af-eyebrow">Open source - Go library - Apache-2.0</span>
<h1 class="af-display">Is it listed?<br><em>And can you trust the answer?</em></h1>
<p class="af-lead">reputation asks DNS blocklists about an IP address or a domain and returns one result per list: listed, not listed, unknown, error or unsupported, with the codes, the DNS response and the list's own test entry behind it.</p>
<div class="af-actions">
<a class="af-button af-button--primary" href="docs/quickstart/">Quickstart</a>
<a class="af-button" href="https://github.com/afluem/reputation">View on GitHub</a>
</div>
{{< install command="go get github.com/afluem/reputation" >}}
</div>
<div class="af-hero-object">
{{< stamp port="127.0.0.2" caption="Test entry" name="reputation" size="lg" >}}
</div>
</section>

<div class="hx:mt-16"></div>

<section class="not-prose">
<span class="af-eyebrow">Three checks of 192.0.2.10</span>
<h2 class="af-title">NXDOMAIN is not a clean result.</h2>
<p class="af-lead">All three lists answered. Only one answer says something about the address.</p>

{{< receipt title="CheckIP" target="192.0.2.10" >}}
spamhaus-zen  NXDOMAIN, test entry 127.0.0.2 listed
  <span class="af-ok">not_listed</span>

spamhaus-zen  NXDOMAIN, test entry 127.0.0.2 also NXDOMAIN
  <span class="af-warn">unknown</span> unverified <span class="af-dim">the resolver is likely blocked</span>

spamhaus-zen  127.255.255.254
  <span class="af-fail">error</span> access_denied <span class="af-dim">query via a public resolver</span>
{{< /receipt >}}

</section>

<div class="hx:mt-16"></div>

{{< hextra/feature-grid >}}
  {{< hextra/feature-card
    title="Five statuses, no booleans"
    subtitle="listed and not_listed are observations. unknown, error and unsupported say why there is none, with a stable reason."
  >}}
  {{< hextra/feature-card
    title="Every answer is confirmed"
    subtitle="A negative answer counts only if the list's always-listed test entry is listed through the same resolver; a listing only if its never-listed entry is not."
  >}}
  {{< hextra/feature-card
    title="Codes from the operator"
    subtitle="Each built-in list carries its documented codes, refusal codes and test entries, with the page they come from."
  >}}
  {{< hextra/feature-card
    title="The DNS evidence"
    subtitle="Query names, response codes, A records, the SOA, TTLs and Extended DNS Errors are in every result and in the JSON."
  >}}
  {{< hextra/feature-card
    title="Nothing enabled by default"
    subtitle="You name every list you query, because each operator has usage terms. Keys are redacted from every result."
  >}}
  {{< hextra/feature-card
    title="Quiet by design"
    subtitle="No telemetry, cache, background work or HTTP. At most two DNS queries per list per check, bounded concurrency."
  >}}
{{< /hextra/feature-grid >}}

<div class="hx:mt-16"></div>

<div class="hx:w-full">

{{< cards cols="3" >}}
  {{< card link="docs/quickstart" title="Quickstart" icon="lightning-bolt" subtitle="Check an address and a domain." >}}
  {{< card link="docs/concepts/reading-a-report" title="Reading a report" icon="academic-cap" subtitle="Statuses, reasons and evidence." >}}
  {{< card link="docs/guides/choosing-a-resolver" title="Choosing a resolver" icon="shield-check" subtitle="Why public resolvers give unknown." >}}
{{< /cards >}}

</div>
