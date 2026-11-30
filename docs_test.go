package reputation

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the generated documentation pages")

const (
	reasonsPage   = "docs/content/docs/reference/reasons.md"
	providersPage = "docs/content/docs/reference/providers.md"
)

var reasonDocs = []struct {
	reason  Reason
	status  Status
	meaning string
	next    string
}{
	{ReasonUnsupportedTarget, StatusUnsupported,
		"The provider does not list this kind of target, such as an IPv6 address for SpamCop or an IP address for a domain list. No query was sent.",
		"Nothing is wrong. Add a provider that lists this target type if you need coverage for it."},
	{ReasonQueryTooLong, StatusUnsupported,
		"The target and the zone together would exceed the 253 octets a DNS name may have (RFC 1035 section 2.3.4). No query was sent.",
		"Check a shorter name. Domain lists such as the Spamhaus DBL also match subdomains of a listed domain, so the parent domain is often enough."},
	{ReasonTimeout, StatusError,
		"No response arrived within `Config.Timeout`, for the target or for the test entry that confirms it.",
		"Check that the resolver answers. A list that shuts down often points its name servers at unreachable addresses (RFC 6471 section 3.4), so a timeout that persists for one list can mean the list is gone. IPv6 lookups through a resolver that minimises query names can take several hundred milliseconds; raise the timeout if only IPv6 times out."},
	{ReasonServFail, StatusError,
		"The resolver answered SERVFAIL: it could not get an answer from the list's servers.",
		"Read `Response.ExtendedErrors` and the resolver's logs. Spamhaus answers REFUSED to a DQS key that lacks the service, which resolvers pass on as SERVFAIL."},
	{ReasonRefused, StatusError,
		"The resolver answered REFUSED, usually because its access control does not allow this host.",
		"Allow the host on the resolver, or set `Config.Resolver` to one that serves it."},
	{ReasonRCode, StatusError,
		"The resolver answered another error code, such as FORMERR or NOTIMP. `Response.RCode` names it. The query is not sent again.",
		"Check the resolver; blocklist queries are ordinary A queries with EDNS0, which every current recursive resolver supports."},
	{ReasonMalformed, StatusError,
		"The reply could not be parsed, or it answered a different question. It was discarded whole; no part of it was used.",
		"A broken resolver or middlebox is on the path. Query another resolver."},
	{ReasonNetwork, StatusError,
		"The query could not be sent, or the connection failed, for example with ICMP port unreachable.",
		"Check `Config.Resolver` and the route to it."},
	{ReasonCanceled, StatusError,
		"The context passed to `CheckIP` or `CheckDomain` ended before this provider finished. The check also returned the context's error.",
		"Give the check more time; finished results in the same report are still valid."},
	{ReasonAccessDenied, StatusError,
		"The list answered a documented refusal code: Spamhaus 127.255.255.254 for queries through a public or open resolver or from unattributable rDNS, 127.255.255.250 for a disabled DQS key, 127.255.255.251 for a key used illegally.",
		"Query through a recursive resolver on your own network, or use the provider's keyed service, such as `SpamhausZENDQS`. The refusal says nothing about the target."},
	{ReasonRateLimited, StatusError,
		"The list answered its documented over-limit code: Spamhaus 127.255.255.255, for an excessive number of queries from the resolver.",
		"Run your own caching resolver, reduce the query volume, or move to the provider's paid service."},
	{ReasonProviderError, StatusError,
		"The list answered another documented error code, such as Spamhaus 127.255.255.252 (a typing error in the zone name) or 127.0.1.255 (an IP address sent to the DBL).",
		"The provider definition is likely wrong. Compare it with the page in `Provider.Documentation`."},
	{ReasonUnexpectedAnswer, StatusError,
		"An A record outside 127.0.0.0/8, a CNAME leading out of the list's zone, or NXDOMAIN together with A records. RFC 6471 section 3.3 calls a list that answers outside 127.0.0.0/8 non-functional; this is how every lookup answered when the spamcop.net domain expired in January 2021.",
		"Trust nothing from this list until its test entries answer correctly again, and check whether its domain is still registered."},
	{ReasonUndocumentedCode, StatusUnknown,
		"The list answered only codes that the provider definition does not document. An undocumented code is not evidence of a listing.",
		"Compare the code with the provider's current documentation. If the operator documents it, add it to the provider with its source."},
	{ReasonFiltered, StatusUnknown,
		"The resolver, not the list, produced the answer: it carried Extended DNS Error 4 (Forged Answer), 15 (Blocked), 16 (Censored) or 17 (Filtered), or, for a negative answer, an SOA record that does not own the query name, such as the root zone's.",
		"Use a resolver that does not filter or rewrite blocklist zones."},
	{ReasonStale, StatusUnknown,
		"The answer came from a stale cache (Extended DNS Error 3 or 19), so the resolver could not reach the list's servers and the list may have changed since.",
		"Check again later. If it persists, the list may be offline."},
	{ReasonUnverified, StatusUnknown,
		"The test entry did not confirm the answer. After a negative answer, the entry the list always lists (127.0.0.2 for IPv4 lists) was not listed: the provider may refuse the resolver, which Spamhaus says public resolvers get \"in most cases\" as NXDOMAIN, or the list may be offline. After a listing, the entry the list never lists (127.0.0.1) was listed, so the list may be answering every query. It is also the reason when the answer and its test entry came from different servers.",
		"Look at `Result.Test`. Query through a recursive resolver on your own network, and check the provider's status."},
}

var providerDocs = []struct {
	constructor string
	provider    Provider
	terms       string
}{
	{"SpamhausZEN()", SpamhausZEN(), "Free for non-commercial use by small and medium organizations, through a resolver on your own network ([fair use policy](https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/)). Commercial use needs a DQS subscription. Public and cloud resolvers get 127.255.255.254 or NXDOMAIN."},
	{"SpamhausZENDQS(key)", SpamhausZENDQS("key"), "The free DQS has the terms of the public mirrors; the paid DQS covers commercial use ([DQS](https://www.spamhaus.com/data-access/free-data-query-service/)). The key is part of every query name."},
	{"SpamhausDBL()", SpamhausDBL(), "As SpamhausZEN. Spamhaus says codes 127.0.1.102 to 127.0.1.199 (abused legitimate domains) are for scoring, not blocking."},
	{"SpamhausDBLDQS(key)", SpamhausDBLDQS("key"), "As SpamhausZENDQS."},
	{"SURBL()", SURBL(), "Free only for organizations with fewer than 1,000 users or 250,000 messages a day, and not inside paid products or services ([usage policy](https://www.surbl.org/usage-policy)); larger users need a data feed. SURBL lists domains found in links in message bodies, not senders. The listed test entry `test.surbl.org` is SURBL's; SURBL documents no never-listed entry, so the RFC 5782 `invalid` is used, which answered NXDOMAIN on 2026-11-30."},
	{"PSBL()", PSBL(), "Free for anyone ([usage](https://psbl.org/usage/)). Removal is self-service and takes effect within about half an hour; PSBL's own FAQ warns that a listed mail server \"may well be a false positive\" ([FAQ](https://psbl.org/faq/)). PSBL does not document test entries; the RFC 5782 entries answered as expected on 2026-11-30."},
	{"Mailspike()", Mailspike(), "Free only for sites under 100,000 messages and 100,000 queries a day, in terms last published in 2023 ([archived usage page](https://web.archive.org/web/20230605144115/https://mailspike.org/usage.html)); the current site, mailspike.io, publishes no DNS terms. The code meanings come from the same archived page. Mailspike does not document test entries; the RFC 5782 entries answered as expected on 2026-11-30."},
	{"NordSpam()", NordSpam(), "Free for commercial and non-commercial use; NordSpam asks to be contacted above 10,000 queries a day ([usage](https://www.nordspam.com/usage/)). Removal is free on request ([delist](https://www.nordspam.com/delist/)). The test entries 127.0.0.2, ::ffff:7f00:2 and 127.0.0.1 are NordSpam's; the IPv6 never-listed entry is the RFC 5782 default."},
	{"NordSpamDBL()", NordSpamDBL(), "As NordSpam. The test entries `test` and `invalid` are NordSpam's. NordSpam does not say whether subdomains of a listed domain match."},
	{"SpamEatingMonkey()", SpamEatingMonkey(), "Free; the operator says the data \"should be used in scoring systems only\" and asks to be told first above 100,000 queries a day or 5 queries a second, which it calls not mandatory ([services](https://spameatingmonkey.com/services), [FAQ](https://spameatingmonkey.com/templates/faq.template.html)). The test entries are the operator's. Listings end 15 days after the last trap hit."},
	{"SpamEatingMonkeyIPv6()", SpamEatingMonkeyIPv6(), "As SpamEatingMonkey, for IPv6 addresses; the operator documents the mapped test entries ::ffff:7f00:2 and ::ffff:7f00:1."},
	{"SpamCop()", SpamCop(), "Free; donations are invited ([FAQ](https://www.spamcop.net/fom-serve/cache/299.html)). SpamCop recommends scoring rather than outright blocking, and listings expire 24 hours after the last report ([FAQ](https://www.spamcop.net/fom-serve/cache/297.html)). SpamCop does not document test entries; the RFC 5782 entries answered as expected on 2026-11-30."},
}

func reasonConstants(t *testing.T) []Reason {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "report.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []Reason
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, s := range gd.Specs {
			vs := s.(*ast.ValueSpec)
			if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "Reason" {
				continue
			}
			for _, v := range vs.Values {
				lit, err := strconv.Unquote(v.(*ast.BasicLit).Value)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, Reason(lit))
			}
		}
	}
	return out
}

func TestReasonDocsCoverEveryReason(t *testing.T) {
	documented := map[Reason]bool{}
	for _, d := range reasonDocs {
		documented[d.reason] = true
	}
	consts := reasonConstants(t)
	for _, r := range consts {
		if !documented[r] {
			t.Errorf("reason %s has no entry in reasonDocs", r)
		}
	}
	if len(consts) != len(reasonDocs) {
		t.Errorf("%d reason constants, %d documented", len(consts), len(reasonDocs))
	}
}

func generateReasons() []byte {
	var b bytes.Buffer
	b.WriteString("---\ntitle: Reasons\nweight: 2\ndescription: Every reason a result can carry, what it means and what to do.\n---\n\n")
	b.WriteString("<!-- Generated by `just golden` from docs_test.go. Do not edit. -->\n\n")
	b.WriteString("A result with status `listed` or `not_listed` has no reason. Every other\nresult has exactly one, and `Result.Err` explains it in a sentence.\n\n")
	b.WriteString("| Reason | Status |\n|---|---|\n")
	for _, d := range reasonDocs {
		fmt.Fprintf(&b, "| [`%s`](#%s) | `%s` |\n", d.reason, d.reason, d.status)
	}
	for _, d := range reasonDocs {
		fmt.Fprintf(&b, "\n## %s\n\nStatus `%s`. %s\n\n%s\n", d.reason, d.status, d.meaning, d.next)
	}
	return b.Bytes()
}

func targetsOf(p Provider) string {
	var t []string
	if p.IPv4 {
		t = append(t, "IPv4")
	}
	if p.IPv6 {
		t = append(t, "IPv6")
	}
	if p.Domains {
		t = append(t, "domains")
	}
	return strings.Join(t, ", ")
}

func generateProviders(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	b.WriteString("---\ntitle: Providers\nweight: 1\ndescription: The built-in providers, their codes, test entries and usage terms.\n---\n\n")
	b.WriteString("<!-- Generated by `just golden` from providers.go and docs_test.go. Do not edit. -->\n\n")
	b.WriteString("No provider is enabled by default. Each one is a value returned by a\nfunction; pass the ones whose terms you meet in `Config.Providers`.\n")
	for _, d := range providerDocs {
		c, err := compileProvider(d.provider)
		if err != nil {
			t.Fatal(err)
		}
		tests := c.Tests
		fmt.Fprintf(&b, "\n## %s\n\n", d.constructor)
		fmt.Fprintf(&b, "| | |\n|---|---|\n")
		fmt.Fprintf(&b, "| Name | `%s` |\n| Zone | `%s` |\n| Targets | %s |\n", c.Name, c.shown, targetsOf(c.Provider))
		if c.IPv4 {
			fmt.Fprintf(&b, "| IPv4 test entries | listed `%s`, unlisted `%s` |\n", tests.ListedIPv4, tests.UnlistedIPv4)
		}
		if c.IPv6 {
			fmt.Fprintf(&b, "| IPv6 test entries | listed `%s`, unlisted `%s` |\n", tests.ListedIPv6, tests.UnlistedIPv6)
		}
		if c.Domains {
			fmt.Fprintf(&b, "| Domain test entries | listed `%s`, unlisted `%s` |\n", tests.ListedDomain, tests.UnlistedDomain)
		}
		if c.Bitmask {
			fmt.Fprintf(&b, "| Answers | one A record; each listing code is a bit of the last octet |\n")
		}
		fmt.Fprintf(&b, "| Remediation | `%s` |\n| Source | <%s> |\n\n", c.Remediation, c.Documentation)
		fmt.Fprintf(&b, "%s\n\n", d.terms)
		b.WriteString("| Code | Kind | Category or reason | Meaning |\n|---|---|---|---|\n")
		for _, code := range c.Codes {
			kind, name := "listing", code.Category
			if code.Error != "" {
				kind, name = "error", string(code.Error)
			}
			fmt.Fprintf(&b, "| `%s` | %s | `%s` | %s |\n", codeRange(code), kind, name, code.Meaning)
		}
	}
	return b.Bytes()
}

func TestGeneratedDocs(t *testing.T) {
	for path, want := range map[string][]byte{reasonsPage: generateReasons(), providersPage: generateProviders(t)} {
		if *update {
			if err := os.WriteFile(path, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v; run just golden", err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is out of date; run just golden", path)
		}
	}
}
