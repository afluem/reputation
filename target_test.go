package reputation

import (
	"encoding/xml"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestIPTarget(t *testing.T) {
	cases := []struct {
		in, want, reject string
	}{
		{in: "192.0.2.10", want: "10.2.0.192"},
		{in: "198.51.100.7", want: "7.100.51.198"},
		{in: "203.0.113.200", want: "200.113.0.203"},
		{in: "8.8.4.4", want: "4.4.8.8"},
		{in: "192.0.0.9", want: "9.0.0.192"},
		{in: "192.88.99.1", want: "1.99.88.192"},
		{in: "::ffff:192.0.2.1", want: "1.2.0.192"},
		{in: "64:ff9b::192.0.2.1", want: "1.2.0.192"},
		{in: "2001:db8::1", want: "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2"},
		{in: "2002:c000:201::1", want: "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.2.0.0.0.0.c.2.0.0.2"},
		{in: "2001::1", want: "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.2"},
		{in: "10.1.2.3", reject: "Private-Use"},
		{in: "172.16.0.1", reject: "Private-Use"},
		{in: "192.168.1.254", reject: "Private-Use"},
		{in: "100.64.0.1", reject: "Shared Address Space"},
		{in: "127.0.0.2", reject: "Loopback"},
		{in: "169.254.1.1", reject: "Link Local"},
		{in: "0.0.0.0", reject: "This host"},
		{in: "192.0.0.1", reject: "IPv4 Service Continuity"},
		{in: "198.18.0.1", reject: "Benchmarking"},
		{in: "240.0.0.1", reject: "Reserved"},
		{in: "255.255.255.255", reject: "Limited Broadcast"},
		{in: "224.0.0.251", reject: "multicast"},
		{in: "::1", reject: "Loopback"},
		{in: "::", reject: "Unspecified"},
		{in: "::ffff:10.0.0.1", reject: "Private-Use"},
		{in: "64:ff9b::a00:1", reject: "Private-Use"},
		{in: "64:ff9b:1::1", reject: "IPv4-IPv6 Translat."},
		{in: "fd00::1", reject: "Unique-Local"},
		{in: "fe80::1", reject: "Link-Local"},
		{in: "fe80::1%eth0", reject: "zone"},
		{in: "ff02::1", reject: "multicast"},
		{in: "2001:2::1", reject: "Benchmarking"},
		{in: "5f00::1", reject: "SRv6"},
		{in: "4000::1", reject: "2000::/3"},
	}
	for _, tc := range cases {
		got, err := ipTarget(netip.MustParseAddr(tc.in))
		if tc.reject != "" {
			if !errors.Is(err, ErrInvalidTarget) || !strings.Contains(err.Error(), tc.reject) {
				t.Errorf("%s: err %v, want ErrInvalidTarget mentioning %q", tc.in, err, tc.reject)
			}
			continue
		}
		if err != nil || got.label != tc.want {
			t.Errorf("%s: label %q, err %v, want %q", tc.in, got.label, err, tc.want)
		}
	}
	if _, err := ipTarget(netip.Addr{}); !errors.Is(err, ErrInvalidTarget) {
		t.Errorf("zero Addr: %v", err)
	}
}

type ianaRegistry struct {
	Updated string `xml:"updated"`
	Records []struct {
		Address string `xml:"address"`
		Global  struct {
			Text string `xml:",chardata"`
		} `xml:"global"`
	} `xml:"registry>record"`
}

func TestSpecialPurposeMatchesIANA(t *testing.T) {
	want := map[netip.Prefix]string{}
	for _, file := range []string{"testdata/iana/iana-ipv4-special-registry.xml", "testdata/iana/iana-ipv6-special-registry.xml"} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var reg ianaRegistry
		if err := xml.Unmarshal(b, &reg); err != nil {
			t.Fatal(err)
		}
		if reg.Updated != ianaRegistryDate {
			t.Errorf("%s is the %s revision, the table copies %s", file, reg.Updated, ianaRegistryDate)
		}
		for _, r := range reg.Records {
			for _, a := range strings.Split(r.Address, ",") {
				a = strings.TrimSpace(a)
				if strings.Contains(a, "[") {
					a = a[:strings.Index(a, "[")]
				}
				want[netip.MustParsePrefix(strings.TrimSpace(a))] = strings.TrimSpace(r.Global.Text)
			}
		}
	}
	got := map[netip.Prefix]string{}
	for _, s := range specialPurpose {
		got[s.prefix] = s.global
	}
	for p, g := range want {
		if have, ok := got[p]; !ok || have != g {
			t.Errorf("%s: registry says global %q, table has %q (present %v)", p, g, have, ok)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("%s is in the table but not in the registry", p)
		}
	}
}

func TestNormalizeDomain(t *testing.T) {
	cases := []struct {
		in, want, reject string
	}{
		{in: "example.com", want: "example.com"},
		{in: "EXAMPLE.com.", want: "example.com"},
		{in: "Mail.Example.COM", want: "mail.example.com"},
		{in: "bücher.example", want: "xn--bcher-kva.example"},
		{in: "XN--BCHER-KVA.example", want: "xn--bcher-kva.example"},
		{in: "faß.de", want: "xn--fa-hia.de"},
		{in: "a.b.c.d.example.test", want: "a.b.c.d.example.test"},
		{in: strings.Repeat("a", 63) + ".example", want: strings.Repeat("a", 63) + ".example"},
		{in: "", reject: "empty"},
		{in: " example.com", reject: "whitespace"},
		{in: "example.com\n", reject: "whitespace"},
		{in: "192.0.2.1", reject: "CheckIP"},
		{in: "2001:db8::1", reject: "CheckIP"},
		{in: "[192.0.2.1]", reject: "CheckIP"},
		{in: "a..b.example", reject: "empty label"},
		{in: "example.com..", reject: "empty label"},
		{in: ".example.com", reject: "empty label"},
		{in: strings.Repeat("a", 64) + ".example", reject: "64-octet label"},
		{in: strings.Repeat("abcdefghi.", 26) + "example", reject: "at most 253"},
		{in: "_dmarc.example.com", reject: "not a valid host name"},
		{in: "-bad.example", reject: "not a valid host name"},
		{in: "localhost", reject: "single label"},
		{in: "com", reject: "single label"},
		{in: "printer.local", reject: "RFC 6762"},
		{in: "db.internal", reject: "ICANN"},
		{in: "app.localhost", reject: "RFC 6761"},
		{in: "x.onion", reject: "RFC 7686"},
		{in: "name.alt", reject: "RFC 9476"},
		{in: "router.home.arpa", reject: "RFC 3172"},
		{in: "1.0.0.127.in-addr.arpa", reject: "RFC 3172"},
		{in: "host.123", reject: "numeric"},
	}
	for _, tc := range cases {
		got, err := normalizeDomain(tc.in)
		if tc.reject != "" {
			if !errors.Is(err, ErrInvalidTarget) || !strings.Contains(err.Error(), tc.reject) {
				t.Errorf("%q: got %q, err %v, want ErrInvalidTarget mentioning %q", tc.in, got, err, tc.reject)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%q: got %q, err %v, want %q", tc.in, got, err, tc.want)
		}
	}
}

func FuzzNormalizeDomain(f *testing.F) {
	for _, s := range []string{"example.com", "Bücher.example.", "a..b", "_x.example", "xn--bcher-kva.example", "192.0.2.1", strings.Repeat("a.", 130), "\x87.A", "\xdf.A"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out, err := normalizeDomain(in)
		if err != nil {
			if !errors.Is(err, ErrInvalidTarget) {
				t.Fatalf("%q: error %v does not wrap ErrInvalidTarget", in, err)
			}
			return
		}
		if len(out) > 253 || !utf8.ValidString(out) || out != strings.ToLower(out) || strings.HasSuffix(out, ".") {
			t.Fatalf("%q normalized to %q", in, out)
		}
		for _, r := range out {
			if r > 127 {
				t.Fatalf("%q normalized to non-ASCII %q", in, out)
			}
		}
		if !validHostname(out, 2) {
			t.Fatalf("%q normalized to an invalid host name %q", in, out)
		}
		again, err := normalizeDomain(out)
		if err != nil || again != out {
			t.Fatalf("not idempotent: %q -> %q -> %q (%v)", in, out, again, err)
		}
	})
}
