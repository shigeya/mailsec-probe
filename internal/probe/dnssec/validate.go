package dnssec

import (
	"context"
	"fmt"
	"strings"

	"github.com/shigeya/dnsdata-go/types"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/mailsec-probe/internal/signals"
)

// The values of --dnssec-cut-discovery.
const (
	// CutDiscoveryLabel asks for the DS at every label from the top
	// down (dnsdata-go's default walk).
	CutDiscoveryLabel = "label"
	// CutDiscoverySigner finds the zone cuts from the RRSIG signer
	// names and asks for the DS at the cuts only.
	CutDiscoverySigner = "signer"
)

// ParseCutDiscovery maps a --dnssec-cut-discovery value to dnsdata-go's
// mode. The empty string is the default, label.
func ParseCutDiscovery(s string) (verifier.CutDiscovery, error) {
	switch s {
	case CutDiscoveryLabel, "":
		return verifier.CutByLabel, nil
	case CutDiscoverySigner:
		return verifier.CutBySigner, nil
	default:
		return 0, fmt.Errorf("unknown cut discovery %q (want %s|%s)", s, CutDiscoveryLabel, CutDiscoverySigner)
	}
}

// Validator is the part of [verifier.Verifier] the probe uses.
type Validator interface {
	Validate(ctx context.Context, qname string, qtype uint16) (*verifier.Result, error)
}

// NewValidatorFunc builds a Validator that hands each step of its
// validations to onStep (dnsdata-go's WithStepHandler). The probe calls
// it once per domain, so the counts in Details are the domain's own.
type NewValidatorFunc func(onStep func(verifier.StepEvent)) (Validator, error)

// stepCounts tallies the steps of one Validate call. dnsdata-go calls
// the handler on the goroutine that called Validate, so no lock is
// needed.
type stepCounts struct {
	queries   int
	cacheHits int
	fallbacks []string
}

func (c *stepCounts) add(e verifier.StepEvent) {
	switch e.Kind {
	case verifier.StepQuery:
		c.queries++
	case verifier.StepCacheHit:
		c.cacheHits++
	case verifier.StepCutFallback:
		c.fallbacks = append(c.fallbacks, e.Detail)
	}
}

// runValidate performs chain validation via dnsdata-go.
func (p *Probe) runValidate(ctx context.Context, domain string) signals.Feature {
	if p.NewValidator == nil {
		return unknownFeature("validate mode selected but no Verifier configured", Details{}, nil)
	}
	var counts stepCounts
	v, err := p.NewValidator(counts.add)
	if err != nil {
		return unknownFeature(fmt.Sprintf("build DNSSEC verifier: %v", err), Details{}, nil)
	}

	qname := domain
	if len(qname) == 0 || qname[len(qname)-1] != '.' {
		qname += "."
	}
	r, err := v.Validate(ctx, qname, types.TypeTXT)

	sigs := []signals.Signal{validateSignal(domain, r, err)}
	d := Details{
		CutDiscovery: p.CutDiscovery,
		CutFallback:  counts.fallbacks,
		Queries:      counts.queries,
		CacheHits:    counts.cacheHits,
	}
	if err != nil || r == nil {
		errMsg := "validation error"
		if err != nil {
			errMsg = err.Error()
		}
		d.Verdict = "indeterminate"
		return unknownFeature(fmt.Sprintf("chain validation failed: %s", errMsg), d, sigs)
	}
	d.Verdict = r.Verdict.String()
	d.InsecureAt = r.InsecureAt
	d.InsecureReason = r.InsecureReason
	d.BogusAt = r.BogusAt
	d.BogusReason = r.BogusReason
	d.NegativeReason = r.NegativeReason
	d.ReasonCode = r.ReasonCode

	f := verdictFeature(r, d, sigs)
	if len(counts.fallbacks) > 0 {
		f.Reasons = append(f.Reasons, fmt.Sprintf(
			"zone cuts: signer discovery fell back to the label walk (%s)",
			strings.Join(counts.fallbacks, ", ")))
	}
	return f
}

// validateSignal records the validation call as a Signal.
func validateSignal(domain string, r *verifier.Result, err error) signals.Signal {
	sig := signals.Signal{
		Source: signals.SourceDNSTxt,
		Target: domain,
		OK:     err == nil,
		Meta:   map[string]string{"mode": string(ModeValidate)},
	}
	if err != nil {
		sig.Err = err.Error()
	}
	if r != nil {
		sig.Meta["verdict"] = r.Verdict.String()
	}
	return sig
}

// verdictFeature maps a verdict to the feature status and its reason.
func verdictFeature(r *verifier.Result, d Details, sigs []signals.Signal) signals.Feature {
	switch r.Verdict {
	case verifier.VerdictSecure, verifier.VerdictSecureNoData, verifier.VerdictSecureNXDomain:
		return signals.Feature{
			Name: name, Status: signals.StatusPresent, Confidence: 0.95,
			Reasons: []string{"DNSSEC chain validated from root"},
			Details: d, Signals: sigs,
		}
	case verifier.VerdictInsecure:
		reason := "insecure delegation"
		if r.InsecureAt != "" {
			reason = fmt.Sprintf("insecure delegation at %s", r.InsecureAt)
		}
		if r.InsecureReason != "" {
			reason += " (" + r.InsecureReason + ")"
		}
		return signals.Feature{
			Name: name, Status: signals.StatusAbsent, Confidence: 0.9,
			Reasons: []string{reason},
			Details: d, Signals: sigs,
		}
	case verifier.VerdictBogus:
		reason := "BOGUS"
		if r.BogusAt != "" {
			reason = fmt.Sprintf("BOGUS at %s", r.BogusAt)
		}
		if r.BogusReason != "" {
			reason += ": " + r.BogusReason
		}
		return signals.Feature{
			Name: name, Status: signals.StatusMisconfigured, Confidence: 0.95,
			Reasons: []string{reason},
			Details: d, Signals: sigs,
		}
	default:
		return unknownFeature("DNSSEC verdict indeterminate", d, sigs)
	}
}

// unknownFeature is the feature for a domain whose DNSSEC state could
// not be determined.
func unknownFeature(reason string, d Details, sigs []signals.Signal) signals.Feature {
	return signals.Feature{
		Name: name, Status: signals.StatusUnknown, Confidence: 0,
		Reasons: []string{reason},
		Details: d, Signals: sigs,
	}
}
