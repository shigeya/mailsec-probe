// Package dnssec observes whether the apex zone is DNSSEC-signed.
//
// Two modes are supported:
//
//   - "ad-only" (legacy) — rely on the AD (Authenticated Data) bit set
//     by a validating recursive resolver, augmented by the presence of
//     DS records in the parent zone. No own chain validation. Cheap,
//     but cannot detect BOGUS.
//   - "validate" — perform full chain-of-trust validation via
//     [github.com/shigeya/dnsdata-go/verifier]. Distinguishes BOGUS
//     from INSECURE and surfaces the failure point.
package dnssec

import (
	"context"

	"github.com/shigeya/mailsec-probe/internal/probe/dnsclient"
	"github.com/shigeya/mailsec-probe/internal/signals"
)

const name = "dnssec"

// Mode selects the validation strategy.
type Mode string

const (
	// ModeADOnly relies on the recursive resolver's AD bit plus DS
	// presence. Default for backwards compatibility.
	ModeADOnly Mode = "ad-only"

	// ModeValidate performs chain validation via dnsdata-go.
	ModeValidate Mode = "validate"
)

// Probe observes DNSSEC indicators.
type Probe struct {
	// DNS is the resolver used in ModeADOnly. Always required since
	// the ad-only path falls back to a TXT/DS lookup pair.
	DNS dnsclient.Client

	// Mode selects the validation strategy. Defaults to ModeADOnly
	// when the zero value is used.
	Mode Mode

	// NewValidator builds the chain validator for one domain in
	// ModeValidate, handing it the function that counts its steps.
	// Ignored in ModeADOnly; required (non-nil) when Mode is
	// ModeValidate.
	NewValidator NewValidatorFunc

	// CutDiscovery names how the validator finds zone cuts
	// (CutDiscoveryLabel or CutDiscoverySigner), reported in Details.
	CutDiscovery string
}

// New constructs a ModeADOnly probe (legacy entry point).
func New(d dnsclient.Client) *Probe { return &Probe{DNS: d, Mode: ModeADOnly} }

// NewValidating constructs a ModeValidate probe. newValidator is called
// once per domain; cutDiscovery is the mode it was built with.
func NewValidating(d dnsclient.Client, newValidator NewValidatorFunc, cutDiscovery string) *Probe {
	return &Probe{DNS: d, Mode: ModeValidate, NewValidator: newValidator, CutDiscovery: cutDiscovery}
}

// Name returns the feature name.
func (*Probe) Name() string { return name }

// Details is the structured DNSSEC detail payload.
//
// In ad-only mode only [ADBitOnTXT] and [HasDS] are populated. In
// validate mode the chain-validation outputs are populated instead;
// the legacy fields remain zero so JSON consumers can detect which
// mode produced the report.
type Details struct {
	// Legacy ad-only fields.
	ADBitOnTXT bool `json:"ad_bit_on_txt,omitempty"`
	HasDS      bool `json:"has_ds,omitempty"`

	// Validate-mode fields.
	Verdict        string `json:"verdict,omitempty"`
	InsecureAt     string `json:"insecure_at,omitempty"`
	InsecureReason string `json:"insecure_reason,omitempty"`
	BogusAt        string `json:"bogus_at,omitempty"`
	BogusReason    string `json:"bogus_reason,omitempty"`
	NegativeReason string `json:"negative_reason,omitempty"`
	// ReasonCode is dnsdata-go's machine-readable cause of an Insecure
	// or Bogus verdict (no-ds, opt-out, ds-unsupported, sig-expired, …).
	ReasonCode string `json:"reason_code,omitempty"`
	// CutDiscovery is how the zone cuts were found: label or signer.
	CutDiscovery string `json:"cut_discovery,omitempty"`
	// CutFallback lists why signer discovery fell back to the label
	// walk, once per fallback (unsigned, signer-mismatch, …).
	CutFallback []string `json:"cut_fallback,omitempty"`
	// Queries and CacheHits count the validator's lookups that went to
	// the resolver and those answered from the verifier cache.
	Queries   int `json:"queries,omitempty"`
	CacheHits int `json:"cache_hits,omitempty"`
}

// Summary returns a short human description (used by the human formatter).
// Returns empty string when no indicators are present; the formatter then
// falls back to the verdict reason.
func (d Details) Summary() string {
	if d.Verdict != "" {
		return d.Verdict
	}
	switch {
	case d.HasDS && d.ADBitOnTXT:
		return "DS + AD"
	case d.HasDS:
		return "DS only"
	case d.ADBitOnTXT:
		return "AD only"
	default:
		return ""
	}
}

// Run observes DNSSEC indicators.
func (p *Probe) Run(ctx context.Context, domain string) []signals.Feature {
	return []signals.Feature{p.runOne(ctx, domain)}
}

func (p *Probe) runOne(ctx context.Context, domain string) signals.Feature {
	if p.Mode == ModeValidate {
		return p.runValidate(ctx, domain)
	}
	return p.runADOnly(ctx, domain)
}

// runADOnly retains the Phase 1.0 behaviour: TXT + DS lookups, judging
// from the AD bit and DS presence alone.
func (p *Probe) runADOnly(ctx context.Context, domain string) signals.Feature {
	txt, txtErr := p.DNS.LookupTXT(ctx, domain)
	hasDS, dsErr := p.DNS.HasDS(ctx, domain)

	sigs := []signals.Signal{
		{
			Source: signals.SourceDNSTxt,
			Target: domain,
			OK:     txtErr == nil,
			Meta:   map[string]string{"ad_bit": boolStr(txt.AD)},
		},
		{
			Source: signals.SourceDNSDS,
			Target: domain,
			OK:     dsErr == nil,
			Meta:   map[string]string{"has_ds": boolStr(hasDS)},
		},
	}
	if txtErr != nil {
		sigs[0].Err = txtErr.Error()
	}
	if dsErr != nil {
		sigs[1].Err = dsErr.Error()
	}

	d := Details{
		ADBitOnTXT: txt.AD,
		HasDS:      hasDS,
	}

	if txtErr != nil && dsErr != nil {
		return signals.Feature{
			Name:       name,
			Status:     signals.StatusUnknown,
			Confidence: 0,
			Reasons:    []string{"both TXT and DS lookups failed"},
			Details:    d,
			Signals:    sigs,
		}
	}

	switch {
	case d.HasDS && d.ADBitOnTXT:
		return signals.Feature{
			Name: name, Status: signals.StatusPresent, Confidence: 1.0,
			Reasons: []string{"DS present in parent zone", "AD bit set on TXT response"},
			Details: d, Signals: sigs,
		}
	case d.HasDS:
		reason := "DS present in parent zone (AD bit not set; resolver may not validate)"
		if txtErr != nil {
			reason = "DS present in parent zone (TXT lookup failed: " + txtErr.Error() + ")"
		}
		return signals.Feature{
			Name: name, Status: signals.StatusPresent, Confidence: 0.85,
			Reasons: []string{reason},
			Details: d, Signals: sigs,
		}
	case d.ADBitOnTXT:
		return signals.Feature{
			Name: name, Status: signals.StatusPresent, Confidence: 0.7,
			Reasons: []string{"AD bit set on TXT response (no DS observed)"},
			Details: d, Signals: sigs,
		}
	case txtErr != nil:
		return signals.Feature{
			Name: name, Status: signals.StatusUnknown, Confidence: 0,
			Reasons: []string{"no DS in parent, but the TXT lookup failed: " + txtErr.Error()},
			Details: d, Signals: sigs,
		}
	case dsErr != nil:
		return signals.Feature{
			Name: name, Status: signals.StatusUnknown, Confidence: 0,
			Reasons: []string{"no AD bit on TXT, but the DS lookup failed: " + dsErr.Error()},
			Details: d, Signals: sigs,
		}
	default:
		return signals.Feature{
			Name: name, Status: signals.StatusAbsent, Confidence: 0.8,
			Reasons: []string{"no DS in parent and no AD bit on TXT"},
			Details: d, Signals: sigs,
		}
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
