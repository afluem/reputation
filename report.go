package reputation

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Status is what one provider's answer supports about the target.
type Status string

// Status values. Only StatusListed and StatusNotListed are observations
// about the target; the other three say why there is none.
const (
	// StatusListed: the list answered a documented listing code, and its
	// unlisted test entry was not listed.
	StatusListed Status = "listed"

	// StatusNotListed: the list answered that the target is not listed,
	// and its listed test entry was listed. It says nothing about other
	// lists or about whether mail will be delivered.
	StatusNotListed Status = "not_listed"

	// StatusUnknown: an answer arrived but cannot be trusted or
	// interpreted, such as an undocumented code or a negative answer that a
	// test entry did not confirm.
	StatusUnknown Status = "unknown"

	// StatusError: no usable answer, such as a timeout, SERVFAIL, REFUSED,
	// or a documented error code such as Spamhaus's 127.255.255.254.
	StatusError Status = "error"

	// StatusUnsupported: no query was sent, because the provider does not
	// list this type of target or the query name would be too long.
	StatusUnsupported Status = "unsupported"
)

// Reason is a stable, machine-readable explanation of a status other than
// StatusListed and StatusNotListed. Each value is documented, with what to
// do about it, in the reference on the documentation site.
type Reason string

// Reasons for StatusUnsupported.
const (
	ReasonUnsupportedTarget Reason = "unsupported_target" // the provider does not list this target type
	ReasonQueryTooLong      Reason = "query_too_long"     // the name with the zone exceeds 253 octets
)

// Reasons for StatusError.
const (
	ReasonTimeout          Reason = "dns_timeout"       // no response before Config.Timeout
	ReasonServFail         Reason = "dns_servfail"      // the resolver answered SERVFAIL
	ReasonRefused          Reason = "dns_refused"       // the resolver answered REFUSED
	ReasonRCode            Reason = "dns_rcode"         // another error response code, such as FORMERR
	ReasonMalformed        Reason = "dns_malformed"     // the reply could not be parsed
	ReasonNetwork          Reason = "dns_network"       // the query could not be sent or the connection failed
	ReasonCanceled         Reason = "canceled"          // the caller's context ended first
	ReasonAccessDenied     Reason = "access_denied"     // the list refused this resolver or key with a documented code
	ReasonRateLimited      Reason = "rate_limited"      // the list answered its documented over-limit code
	ReasonProviderError    Reason = "provider_error"    // another documented operational error code
	ReasonUnexpectedAnswer Reason = "unexpected_answer" // an A record outside 127.0.0.0/8 or a CNAME leaving the zone
)

// Reasons for StatusUnknown.
const (
	ReasonUndocumentedCode Reason = "undocumented_code" // only codes the provider does not document
	ReasonFiltered         Reason = "filtered"          // the resolver, not the list, produced the negative answer
	ReasonStale            Reason = "stale"             // the negative answer came from a stale cache
	ReasonUnverified       Reason = "unverified"        // the test entry did not confirm the answer
)

// Report is the outcome of checking one target against every configured
// provider.
type Report struct {
	// Target is the address or domain that was checked, in the form that
	// was queried: an IPv4-mapped or NAT64 address as its IPv4 address, a
	// domain lowercased in its ASCII (A-label) form without a trailing dot.
	Target string

	// Type is the kind of target.
	Type TargetType

	// Start is when the check started; Duration is how long it took.
	Start    time.Time
	Duration time.Duration

	// Results holds one result per provider, in the order of
	// Config.Providers.
	Results []Result
}

// Listed returns the results with StatusListed, in provider order.
func (r *Report) Listed() []Result {
	var out []Result
	for _, res := range r.Results {
		if res.Status == StatusListed {
			out = append(out, res)
		}
	}
	return out
}

// Complete reports whether every provider that lists this type of target
// gave a definitive answer, listed or not listed, and at least one did.
// Results with ReasonUnsupportedTarget do not count against it: a domain
// list says nothing about IP addresses. A report with no listing that is
// not complete does not show that the target is unlisted: some providers
// could not answer.
func (r *Report) Complete() bool {
	definitive := 0
	for _, res := range r.Results {
		switch {
		case res.Status == StatusListed || res.Status == StatusNotListed:
			definitive++
		case res.Reason != ReasonUnsupportedTarget:
			return false
		}
	}
	return definitive > 0
}

// String returns the target on one line and one line per result.
func (r *Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s)", r.Target, r.Type)
	for _, res := range r.Results {
		b.WriteString("\n  ")
		b.WriteString(res.String())
	}
	return b.String()
}

// Result is what one provider said about the target, and the evidence.
type Result struct {
	// Provider is the provider's Name; Zone is its zone, with any key
	// shown as "<key>".
	Provider string
	Zone     string

	// Status is what the answer supports; Reason explains every status
	// other than StatusListed and StatusNotListed, and is empty for those.
	Status Status
	Reason Reason

	// Err describes in one sentence why the status is not listed or not
	// listed, and wraps the underlying error when there is one. It is nil
	// for StatusListed and StatusNotListed.
	Err error

	// Query is the lookup of the target, nil when no query was sent.
	Query *Lookup

	// Test is the lookup of the test entry that confirmed or contradicted
	// Query, nil when it was not needed.
	Test *Lookup

	// Answers interprets each A record of Query's response, sorted by
	// address: one entry per record, or for a bitmask list one per bit set
	// and one for any bits the provider does not document. For a status
	// other than StatusListed they are evidence of what the list answered,
	// not a listing.
	Answers []Answer

	// Remediation is the provider's lookup and removal URL for a listed
	// target, empty otherwise. The package never requests it.
	Remediation string

	// Duration is how long the provider's lookups took.
	Duration time.Duration
}

// Categories returns the categories of the listing answers of a listed
// result, in answer order, such as ["sbl", "xbl"], and nil for any other
// status.
func (r Result) Categories() []string {
	if r.Status != StatusListed {
		return nil
	}
	var out []string
	for _, a := range r.Answers {
		if a.Category != "" {
			out = append(out, a.Category)
		}
	}
	return out
}

// String returns the provider, the status and either the categories and
// codes of a listing or the reason and explanation.
func (r Result) String() string {
	switch {
	case r.Status == StatusListed:
		codes := make([]string, 0, len(r.Answers))
		for _, a := range r.Answers {
			codes = append(codes, a.Addr.String())
		}
		return fmt.Sprintf("%s listed: %s (%s)", r.Provider, strings.Join(r.Categories(), ", "), strings.Join(codes, ", "))
	case r.Err != nil:
		return fmt.Sprintf("%s %s %s: %v", r.Provider, r.Status, r.Reason, r.Err)
	case r.Reason != "":
		return fmt.Sprintf("%s %s %s", r.Provider, r.Status, r.Reason)
	default:
		return fmt.Sprintf("%s %s", r.Provider, r.Status)
	}
}

// Lookup is one query and the response it got.
type Lookup struct {
	// Name is the query name, fully qualified, with any key shown as
	// "<key>".
	Name string

	// Response is nil when no usable response arrived.
	Response *Response
}

// Answer is one A record of a response, interpreted with the provider's
// codes.
type Answer struct {
	// Addr is the record's value.
	Addr netip.Addr

	// Category is set for a documented listing code, Error for a
	// documented operational error code. Both are empty for a value the
	// provider does not document.
	Category string
	Error    Reason

	// Meaning is the provider's description of the code, empty when it is
	// undocumented.
	Meaning string
}

// Kind returns "listing", "error" or "undocumented".
func (a Answer) Kind() string {
	switch {
	case a.Category != "":
		return "listing"
	case a.Error != "":
		return "error"
	default:
		return "undocumented"
	}
}

func millis(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// MarshalJSON encodes the report with snake_case field names, durations in
// milliseconds and a "complete" field with the value of Complete.
func (r Report) MarshalJSON() ([]byte, error) {
	results := r.Results
	if results == nil {
		results = []Result{}
	}
	return json.Marshal(struct {
		Target     string     `json:"target"`
		Type       TargetType `json:"type"`
		Start      time.Time  `json:"start"`
		DurationMS float64    `json:"duration_ms"`
		Complete   bool       `json:"complete"`
		Results    []Result   `json:"results"`
	}{r.Target, r.Type, r.Start, millis(r.Duration), r.Complete(), results})
}

// MarshalJSON encodes the result with snake_case field names; Err becomes
// the string "error", or null.
func (r Result) MarshalJSON() ([]byte, error) {
	var errText *string
	if r.Err != nil {
		errText = optional(r.Err.Error())
	}
	answers := r.Answers
	if answers == nil {
		answers = []Answer{}
	}
	return json.Marshal(struct {
		Provider    string   `json:"provider"`
		Zone        string   `json:"zone"`
		Status      Status   `json:"status"`
		Reason      *string  `json:"reason"`
		Error       *string  `json:"error"`
		Query       *Lookup  `json:"query"`
		Test        *Lookup  `json:"test"`
		Answers     []Answer `json:"answers"`
		Remediation *string  `json:"remediation"`
		DurationMS  float64  `json:"duration_ms"`
	}{r.Provider, r.Zone, r.Status, optional(string(r.Reason)), errText, r.Query, r.Test, answers, optional(r.Remediation), millis(r.Duration)})
}

// MarshalJSON encodes the lookup as {"name", "response"}.
func (l Lookup) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Name     string    `json:"name"`
		Response *Response `json:"response"`
	}{l.Name, l.Response})
}

// MarshalJSON encodes the response with snake_case field names and the TTL
// in seconds.
func (r Response) MarshalJSON() ([]byte, error) {
	type ede struct {
		Code uint16  `json:"code"`
		Name *string `json:"name"`
		Text string  `json:"text"`
	}
	edes := make([]ede, len(r.ExtendedErrors))
	for i, e := range r.ExtendedErrors {
		edes[i] = ede{e.Code, optional(e.Name()), e.Text}
	}
	addrs, cnames := r.Addrs, r.CNAMEs
	if addrs == nil {
		addrs = []netip.Addr{}
	}
	if cnames == nil {
		cnames = []string{}
	}
	return json.Marshal(struct {
		Server         string       `json:"server"`
		RCode          RCode        `json:"rcode"`
		Addrs          []netip.Addr `json:"addrs"`
		CNAMEs         []string     `json:"cnames"`
		SOA            *string      `json:"soa"`
		TTLSeconds     float64      `json:"ttl_s"`
		ExtendedErrors []ede        `json:"extended_errors"`
	}{r.Server, r.RCode, addrs, cnames, optional(r.SOA), r.TTL.Seconds(), edes})
}

// MarshalJSON encodes the answer with its kind.
func (a Answer) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Addr     netip.Addr `json:"addr"`
		Kind     string     `json:"kind"`
		Category *string    `json:"category"`
		Error    *string    `json:"error"`
		Meaning  *string    `json:"meaning"`
	}{a.Addr, a.Kind(), optional(a.Category), optional(string(a.Error)), optional(a.Meaning)})
}
