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

// SURBL returns SURBL's combined public list (multi.surbl.org) for domains:
// host names found in links in message bodies, listed for phishing,
// malware, cracked sites, click trackers, abuse, and disposable email
// domains. A listing says the domain appeared in such links; SURBL's data
// is about message content, not about the senders of mail. The zone is
// wildcarded, so names are queried as given. IP addresses are not
// queried: SURBL says sending IPs must not be checked against it.
//
// The free public service is limited to organizations with fewer than
// 1,000 users or 250,000 messages a day and excludes paid products and
// services (https://www.surbl.org/usage-policy); larger users need a data
// feed. A blocked resolver gets 127.0.0.1, reported as StatusError with
// ReasonAccessDenied. Data feed users can set Zone to their private zone.
func SURBL() Provider {
	return Provider{
		Name:    "surbl",
		Zone:    "multi.surbl.org",
		Domains: true,
		Bitmask: true,
		Codes: []Code{
			{Addr: ip("127.0.0.1"), Error: ReasonAccessDenied, Meaning: "Your access is blocked: see the SURBL usage policy and the Sponsored Data Service (SDS)."},
			{Addr: ip("127.0.0.4"), Category: "dm", Meaning: "DM: disposable email domains."},
			{Addr: ip("127.0.0.8"), Category: "ph", Meaning: "PH: phishing sites."},
			{Addr: ip("127.0.0.16"), Category: "mw", Meaning: "MW: malware sites."},
			{Addr: ip("127.0.0.32"), Category: "ct", Meaning: "CT: click tracker domains."},
			{Addr: ip("127.0.0.64"), Category: "abuse", Meaning: "ABUSE: spam and other abuse sites."},
			{Addr: ip("127.0.0.128"), Category: "cr", Meaning: "CR: cracked sites, which usually still carry their legitimate content."},
		},
		Tests:         TestEntries{ListedDomain: "test.surbl.org"},
		Remediation:   "https://www.surbl.org/surbl-analysis",
		Documentation: "https://www.surbl.org/lists",
	}
}

// PSBL returns the Passive Spam Block List (psbl.surriel.com) for IPv4
// addresses. An IP is listed when it sent mail to PSBL's spam traps, the
// mail was not identified as non-spam, and the IP is not a known mail
// server; listings expire a few weeks after the last trap hit, and anyone
// can remove an IP at once. PSBL's FAQ warns that a listed mail server "may
// well be a false positive". It is free for anyone to query
// (https://psbl.org/usage/) and documents no IPv6 support, so IPv6
// addresses get StatusUnsupported.
func PSBL() Provider {
	return Provider{
		Name:          "psbl",
		Zone:          "psbl.surriel.com",
		IPv4:          true,
		Codes:         []Code{{Addr: ip("127.0.0.2"), Category: "spamtrap", Meaning: "Listed in PSBL: the IP sent mail to PSBL spam traps that was not identified as non-spam, and it is not a known mail server."}},
		Remediation:   "https://psbl.org/listing?ip={target}",
		Documentation: "https://psbl.org/usage/",
	}
}

// Mailspike returns Mailspike's blocklist (bl.mailspike.net) for IPv4
// addresses, operated by AnubisNetworks. It combines IPs seen in spam waves
// (127.0.0.2) with the three worst reputation levels, L5 to L3 (127.0.0.10
// to 127.0.0.12). Other reputation levels the list may return, 127.0.0.13
// to 127.0.0.20, are outside what Mailspike documents for this zone and are
// reported as undocumented.
//
// Mailspike's terms, last published in 2023, limit free use of its public
// DNS service to sites with fewer than 100,000 messages and 100,000 queries
// a day; the current site publishes no terms. IPv6 is not documented, so
// IPv6 addresses get StatusUnsupported.
func Mailspike() Provider {
	return Provider{
		Name: "mailspike",
		Zone: "bl.mailspike.net",
		IPv4: true,
		Codes: []Code{
			{Addr: ip("127.0.0.2"), Category: "spam_wave", Meaning: "Listed in z.mailspike.net: the IP takes part in a current spam wave."},
			{Addr: ip("127.0.0.10"), Category: "l5", Meaning: "L5: worst possible reputation."},
			{Addr: ip("127.0.0.11"), Category: "l4", Meaning: "L4: very bad reputation."},
			{Addr: ip("127.0.0.12"), Category: "l3", Meaning: "L3: bad reputation."},
		},
		Remediation:   "https://mailspike.io/ip_verify",
		Documentation: "https://web.archive.org/web/20230605144115/https://mailspike.org/usage.html",
	}
}

// NordSpam returns NordSpam's blocklist (bl.nordspam.com) for IPv4 and
// IPv6 addresses. Every entry is moderated by hand, and listings do not
// expire on their own; removal is free on request. NordSpam allows use free
// of charge for commercial and non-commercial purposes and asks to be
// contacted above 10,000 queries a day (https://www.nordspam.com/usage/).
// The list is little used by the default configurations of common filters;
// its case is its documentation.
func NordSpam() Provider {
	return Provider{
		Name:          "nordspam",
		Zone:          "bl.nordspam.com",
		IPv4:          true,
		IPv6:          true,
		Codes:         []Code{{Addr: ip("127.0.0.2"), Category: "spam", Meaning: "Listed in NordSpam's blocklist, a moderated list of spam sources whose entries do not expire on their own."}},
		Remediation:   "https://www.nordspam.com/delist/",
		Documentation: "https://www.nordspam.com/usage/",
	}
}

// NordSpamDBL returns NordSpam's domain blocklist (dbl.nordspam.com), under
// the terms of NordSpam. NordSpam does not say whether subdomains of a
// listed domain match, so pass the domain you want judged.
func NordSpamDBL() Provider {
	return Provider{
		Name:          "nordspam-dbl",
		Zone:          "dbl.nordspam.com",
		Domains:       true,
		Codes:         []Code{{Addr: ip("127.0.0.2"), Category: "spam", Meaning: "Listed in NordSpam's domain blocklist, a moderated list whose entries do not expire on their own."}},
		Remediation:   "https://www.nordspam.com/delist/",
		Documentation: "https://www.nordspam.com/usage/",
	}
}

func spamEatingMonkey(name, zone string, ipv6 bool) Provider {
	return Provider{
		Name:          name,
		Zone:          zone,
		IPv4:          !ipv6,
		IPv6:          ipv6,
		Codes:         []Code{{Addr: ip("127.0.0.2"), Category: "spamtrap", Meaning: "Listed by Spam Eating Monkey: the IP sent mail to its spam traps or is listed by its policy; a listing ends 15 days after the last trap hit."}},
		Documentation: "https://spameatingmonkey.com/services",
	}
}

// SpamEatingMonkey returns Spam Eating Monkey's SEM-BLACK list
// (bl.spameatingmonkey.net) for IPv4 addresses. Listings end on their own
// 15 days after the last spam-trap hit, so there is no removal page. The
// operator says its data "should be used in scoring systems only", and
// asks heavy users to tell it first above 100,000 queries a day or 5
// queries a second (https://spameatingmonkey.com/services). IPv6 addresses are
// in a separate zone: see SpamEatingMonkeyIPv6.
func SpamEatingMonkey() Provider {
	return spamEatingMonkey("spameatingmonkey", "bl.spameatingmonkey.net", false)
}

// SpamEatingMonkeyIPv6 returns Spam Eating Monkey's SEM-IPV6BL list
// (bl.ipv6.spameatingmonkey.net) for IPv6 addresses, under the terms of
// SpamEatingMonkey.
func SpamEatingMonkeyIPv6() Provider {
	return spamEatingMonkey("spameatingmonkey-ipv6", "bl.ipv6.spameatingmonkey.net", true)
}
