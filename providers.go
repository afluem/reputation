package reputation

import "net/netip"

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func spamhausErrors() []Code {
	return []Code{
		{Addr: ip("127.255.255.250"), Error: ReasonAccessDenied, Meaning: "The DQS key is disabled."},
		{Addr: ip("127.255.255.251"), Error: ReasonAccessDenied, Meaning: "The DQS key is being used illegally."},
		{Addr: ip("127.255.255.252"), Error: ReasonProviderError, Meaning: "Typing error in the DNSBL name."},
		{Addr: ip("127.255.255.254"), Error: ReasonAccessDenied, Meaning: "Query via a public or open resolver, or from generic unattributable rDNS: query through your own resolver, or use a DQS key."},
		{Addr: ip("127.255.255.255"), Error: ReasonRateLimited, Meaning: "Excessive number of queries from this resolver, outside the usage terms."},
		{Addr: ip("127.255.255.0"), Last: ip("127.255.255.255"), Error: ReasonProviderError, Meaning: "Spamhaus reserves 127.255.255.0/24 for error codes."},
	}
}

func zenCodes() []Code {
	return append([]Code{
		{Addr: ip("127.0.0.2"), Category: "sbl", Meaning: "Listed in the SBL, the Spamhaus Block List."},
		{Addr: ip("127.0.0.3"), Category: "css", Meaning: "Listed in CSS, Spamhaus's automated Combined Spam Sources data."},
		{Addr: ip("127.0.0.4"), Category: "xbl", Meaning: "Listed in the XBL, the Exploits Block List."},
		{Addr: ip("127.0.0.9"), Category: "drop", Meaning: "Listed in DROP or eDROP, returned together with 127.0.0.2."},
		{Addr: ip("127.0.0.10"), Category: "pbl", Meaning: "In the PBL, maintained by the ISP that holds the range; Spamhaus says to use the PBL only against the IP connecting to your mail server."},
		{Addr: ip("127.0.0.11"), Category: "pbl", Meaning: "In the PBL, maintained by Spamhaus; Spamhaus says to use the PBL only against the IP connecting to your mail server."},
		{Addr: ip("127.0.0.30"), Category: "bcl", Meaning: "Listed in the BCL, the Botnet Controller List."},
	}, spamhausErrors()...)
}

func dblCodes() []Code {
	return append([]Code{
		{Addr: ip("127.0.1.2"), Category: "spam", Meaning: "Spam domain."},
		{Addr: ip("127.0.1.4"), Category: "phish", Meaning: "Phishing domain."},
		{Addr: ip("127.0.1.5"), Category: "malware", Meaning: "Malware domain."},
		{Addr: ip("127.0.1.6"), Category: "botnet_cc", Meaning: "Botnet command and control domain."},
		{Addr: ip("127.0.1.2"), Last: ip("127.0.1.99"), Category: "inherently_bad", Meaning: "In the DBL range Spamhaus describes as inherently bad domains, safe to block."},
		{Addr: ip("127.0.1.102"), Category: "abused_spam", Meaning: "Abused legitimate domain, used in spam; Spamhaus says abused-legit codes are for scoring, not blocking."},
		{Addr: ip("127.0.1.103"), Category: "abused_redirector", Meaning: "Abused legitimate domain, used as a spammed redirector; for scoring, not blocking."},
		{Addr: ip("127.0.1.104"), Category: "abused_phish", Meaning: "Abused legitimate domain, used in phishing; for scoring, not blocking."},
		{Addr: ip("127.0.1.105"), Category: "abused_malware", Meaning: "Abused legitimate domain, used by malware; for scoring, not blocking."},
		{Addr: ip("127.0.1.106"), Category: "abused_botnet_cc", Meaning: "Abused legitimate domain, hosting botnet command and control; for scoring, not blocking."},
		{Addr: ip("127.0.1.102"), Last: ip("127.0.1.199"), Category: "abused_legit", Meaning: "In the DBL range Spamhaus describes as abused legitimate domains, for scoring systems only."},
		{Addr: ip("127.0.1.255"), Error: ReasonProviderError, Meaning: "IP queries are not allowed in the DBL."},
	}, spamhausErrors()...)
}

func spamhausZEN(zone, key string) Provider {
	return Provider{
		Name:          "spamhaus-zen",
		Zone:          zone,
		Key:           key,
		KeyRequired:   zone != "zen.spamhaus.org",
		IPv4:          true,
		IPv6:          true,
		Codes:         zenCodes(),
		Tests:         TestEntries{ListedIPv6: ip("::ffff:7f00:9")},
		Remediation:   "https://check.spamhaus.org/query/ip/{target}",
		Documentation: "https://docs.spamhaus.com/datasets/docs/source/10-data-type-documentation/datasets/040-zones.html",
	}
}

func spamhausDBL(zone, key string) Provider {
	return Provider{
		Name:          "spamhaus-dbl",
		Zone:          zone,
		Key:           key,
		KeyRequired:   zone != "dbl.spamhaus.org",
		Domains:       true,
		Codes:         dblCodes(),
		Tests:         TestEntries{ListedDomain: "dbltest.com", UnlistedDomain: "example.com"},
		Remediation:   "https://check.spamhaus.org/",
		Documentation: "https://www.spamhaus.org/faqs/domain-blocklist/",
	}
}

// SpamhausZEN returns Spamhaus ZEN on the public mirrors
// (zen.spamhaus.org), which combines the SBL, CSS, XBL, DROP, PBL and BCL
// data for IPv4 and IPv6 addresses.
//
// Spamhaus provides the public mirrors free of charge only for
// non-commercial use by small and medium organizations, queried through a
// resolver on your own network (https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/).
// Queries through public, cloud and many ISP resolvers get the error code
// 127.255.255.254 or NXDOMAIN; the first gives StatusError with
// ReasonAccessDenied, the second StatusUnknown, because the test entry is
// not listed either. Commercial use needs a DQS key: see SpamhausZENDQS.
func SpamhausZEN() Provider { return spamhausZEN("zen.spamhaus.org", "") }

// SpamhausZENDQS returns Spamhaus ZEN through the Data Query Service
// (<key>.zen.dq.spamhaus.net), with the key from your Spamhaus account.
// The free DQS has the same usage terms as the public mirrors; paid DQS
// covers commercial use. The key is part of every query name, so every DNS
// server on the path sees it; the package shows it as "<key>". New fails
// when key is empty.
func SpamhausZENDQS(key string) Provider { return spamhausZEN("zen.dq.spamhaus.net", key) }

// SpamhausDBL returns the Spamhaus Domain Block List on the public mirrors
// (dbl.spamhaus.org). It lists domains found in spam and abuse; a listed
// domain's subdomains also match, so names are queried exactly as given.
// Codes 127.0.1.102 to 127.0.1.199 mark abused legitimate domains, which
// Spamhaus says are for scoring, not blocking. The usage terms are those of
// SpamhausZEN.
func SpamhausDBL() Provider { return spamhausDBL("dbl.spamhaus.org", "") }

// SpamhausDBLDQS returns the Spamhaus DBL through the Data Query Service
// (<key>.dbl.dq.spamhaus.net). See SpamhausZENDQS for the key.
func SpamhausDBLDQS(key string) Provider { return spamhausDBL("dbl.dq.spamhaus.net", key) }

// SpamCop returns the SpamCop Blocking List (bl.spamcop.net), operated by
// Cisco, for IPv4 addresses. It lists IPs that SpamCop users reported as
// sending spam, and a listing expires 24 hours after the last report;
// SpamCop recommends using it for scoring rather than outright blocking.
// It is free to query. SpamCop documents no IPv6 support, so IPv6
// addresses get StatusUnsupported.
func SpamCop() Provider {
	return Provider{
		Name:          "spamcop",
		Zone:          "bl.spamcop.net",
		IPv4:          true,
		Codes:         []Code{{Addr: ip("127.0.0.2"), Category: "spam", Meaning: "Listed in the SpamCop Blocking List: SpamCop users reported spam from this IP, and the listing expires 24 hours after the last report."}},
		Remediation:   "https://www.spamcop.net/bl.shtml?{target}",
		Documentation: "https://www.spamcop.net/fom-serve/cache/291.html",
	}
}
