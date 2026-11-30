package reputation

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestReportJSON(t *testing.T) {
	ps := []Provider{SpamhausZEN(), SpamCop(), SpamhausDBL()}
	f := healthy(t, ps...)
	f.listed(zenQuery, "127.0.0.2", "127.0.0.99")
	f.set("10.2.0.192.bl.spamcop.net.", fakeReply{wait: true})
	c, err := New(Config{Providers: ps, Resolver: f, Timeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	report, err := c.CheckIP(context.Background(), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Target     string  `json:"target"`
		Type       string  `json:"type"`
		Start      string  `json:"start"`
		DurationMS float64 `json:"duration_ms"`
		Complete   bool    `json:"complete"`
		Results    []struct {
			Provider string  `json:"provider"`
			Zone     string  `json:"zone"`
			Status   string  `json:"status"`
			Reason   *string `json:"reason"`
			Error    *string `json:"error"`
			Query    *struct {
				Name     string `json:"name"`
				Response *struct {
					Server         string   `json:"server"`
					RCode          string   `json:"rcode"`
					Addrs          []string `json:"addrs"`
					CNAMEs         []string `json:"cnames"`
					SOA            *string  `json:"soa"`
					TTL            float64  `json:"ttl_s"`
					ExtendedErrors []any    `json:"extended_errors"`
				} `json:"response"`
			} `json:"query"`
			Test    *json.RawMessage `json:"test"`
			Answers []struct {
				Addr     string  `json:"addr"`
				Kind     string  `json:"kind"`
				Category *string `json:"category"`
				Error    *string `json:"error"`
				Meaning  *string `json:"meaning"`
			} `json:"answers"`
			Remediation *string `json:"remediation"`
			DurationMS  float64 `json:"duration_ms"`
		} `json:"results"`
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if got.Target != "192.0.2.10" || got.Type != "ipv4" || got.Complete || len(got.Results) != 3 || got.Start == "" {
		t.Fatalf("%s", b)
	}
	zen, spamcop, dbl := got.Results[0], got.Results[1], got.Results[2]
	if zen.Status != "listed" || zen.Reason != nil || zen.Error != nil || zen.Remediation == nil || zen.Test == nil {
		t.Errorf("zen: %+v", zen)
	}
	if r := zen.Query.Response; r.RCode != "NOERROR" || r.Server != "192.0.2.53:53" || r.TTL != 60 || r.CNAMEs == nil || r.ExtendedErrors == nil {
		t.Errorf("zen response: %+v", r)
	}
	if len(zen.Answers) != 2 || zen.Answers[0].Kind != "listing" || *zen.Answers[0].Category != "sbl" || zen.Answers[1].Kind != "undocumented" || zen.Answers[1].Meaning != nil {
		t.Errorf("zen answers: %s", b)
	}
	if spamcop.Status != "error" || *spamcop.Reason != "dns_timeout" || spamcop.Error == nil || spamcop.Query.Response != nil || spamcop.Answers == nil {
		t.Errorf("spamcop: %s", b)
	}
	if dbl.Status != "unsupported" || dbl.Query != nil || *dbl.Reason != "unsupported_target" {
		t.Errorf("dbl: %s", b)
	}
}

func TestStrings(t *testing.T) {
	r := &Report{Target: "192.0.2.10", Type: TargetIPv4, Results: []Result{
		{Provider: "a", Status: StatusNotListed},
		{Provider: "b", Status: StatusUnsupported, Reason: ReasonUnsupportedTarget},
	}}
	if got, want := r.String(), "192.0.2.10 (ipv4)\n  a not_listed\n  b unsupported unsupported_target"; got != want {
		t.Errorf("Report.String() = %q, want %q", got, want)
	}
	if got := RCode(23).String(); got != "RCODE23" {
		t.Errorf("RCode(23) = %q", got)
	}
	if got := (ExtendedError{Code: 15, Text: "\x1b[31m"}).String(); got != "EDE 15 (Blocked)" {
		t.Errorf("EDE 15 = %q", got)
	}
	if got := (ExtendedError{Code: 99}).String(); got != "EDE 99" {
		t.Errorf("EDE 99 = %q", got)
	}
	if (&Report{}).Complete() || (&Report{}).Listed() != nil {
		t.Error("an empty report")
	}
}

func FuzzInterpret(f *testing.F) {
	f.Add(uint8(0), []byte{127, 0, 0, 2})
	f.Add(uint8(0), []byte{127, 255, 255, 254, 127, 0, 0, 2})
	f.Add(uint8(3), []byte{})
	f.Add(uint8(0), []byte{203, 0, 113, 80})
	f.Add(uint8(2), []byte{127, 0, 0, 2})
	zen, err := compileProvider(SpamhausZEN())
	if err != nil {
		f.Fatal(err)
	}
	surbl, err := compileProvider(SURBL())
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, rcode uint8, raw []byte) {
		for _, p := range []*provider{zen, surbl} {
			checkInterpret(t, p, rcode, raw)
		}
	})
}

func checkInterpret(t *testing.T, p *provider, rcode uint8, raw []byte) {
	resp := &Response{RCode: RCode(rcode % 24)}
	for i := 0; i+4 <= len(raw) && i < 64; i += 4 {
		resp.Addrs = append(resp.Addrs, netip.AddrFrom4([4]byte(raw[i:i+4])))
	}
	o := interpret(p, resp, "x."+p.zone+".")
	switch o.kind {
	case kindListed:
		if resp.RCode != RCodeNoError {
			t.Fatalf("listed on %v", resp.RCode)
		}
		listing := false
		for _, a := range o.answers {
			if !loopback4.Contains(a.Addr) || a.Error != "" {
				t.Fatalf("listed with answer %+v", a)
			}
			listing = listing || a.Category != ""
		}
		if !listing {
			t.Fatal("listed without a listing code")
		}
	case kindNegative:
		if (resp.RCode != RCodeNXDomain && resp.RCode != RCodeNoError) || len(resp.Addrs) > 0 {
			t.Fatalf("negative for %v with %v", resp.RCode, resp.Addrs)
		}
	default:
		if o.reason == "" || o.err == nil {
			t.Fatalf("%v without a reason or error", o.kind)
		}
	}
}
