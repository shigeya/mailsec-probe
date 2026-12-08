package dnssec

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/mailsec-probe/internal/probe/dnsclient"
	"github.com/shigeya/mailsec-probe/internal/signals"
)

// fakeValidator emits steps to the handler it was built with, then
// returns a fixed Result.
type fakeValidator struct {
	onStep func(verifier.StepEvent)
	steps  []verifier.StepEvent
	res    *verifier.Result
	err    error
}

func (f *fakeValidator) Validate(_ context.Context, _ string, _ uint16) (*verifier.Result, error) {
	for _, s := range f.steps {
		if f.onStep != nil {
			f.onStep(s)
		}
	}
	return f.res, f.err
}

// fakeFactory builds a fresh fakeValidator per call and counts the calls.
func fakeFactory(steps []verifier.StepEvent, res *verifier.Result, err error, calls *int) NewValidatorFunc {
	return func(onStep func(verifier.StepEvent)) (Validator, error) {
		*calls++
		return &fakeValidator{onStep: onStep, steps: steps, res: res, err: err}, nil
	}
}

func step(kind, detail string) verifier.StepEvent {
	return verifier.StepEvent{Kind: kind, Zone: "example.com.", Detail: detail}
}

func runValidating(t *testing.T, p *Probe) (signals.Feature, Details) {
	t.Helper()
	f := p.Run(context.Background(), "example.com")[0]
	d, ok := f.Details.(Details)
	if !ok {
		t.Fatalf("Details is %T, want Details", f.Details)
	}
	return f, d
}

func TestValidate_ReasonCodeIsAField(t *testing.T) {
	// Arrange
	calls := 0
	res := &verifier.Result{
		Verdict:        verifier.VerdictInsecure,
		InsecureAt:     "example.com.",
		InsecureReason: "NSEC3 opt-out covers hash of example.com.",
		ReasonCode:     verifier.CodeOptOut,
	}
	p := NewValidating(dnsclient.NewMock(), fakeFactory(nil, res, nil, &calls), CutDiscoveryLabel)

	// Act
	f, d := runValidating(t, p)

	// Assert
	if f.Status != signals.StatusAbsent {
		t.Fatalf("status = %s, want absent", f.Status)
	}
	if d.ReasonCode != "opt-out" {
		t.Fatalf("ReasonCode = %q, want opt-out", d.ReasonCode)
	}
}

func TestValidate_CountsQueriesCacheHitsAndFallbacks(t *testing.T) {
	// Arrange
	calls := 0
	steps := []verifier.StepEvent{
		step(verifier.StepQuery, "TXT"),
		step(verifier.StepCacheHit, "DNSKEY"),
		step(verifier.StepCutFallback, verifier.CutFallbackUnsigned),
		step(verifier.StepQuery, "DS"),
		step(verifier.StepCacheHit, "DS"),
		step(verifier.StepQuery, "DNSKEY"),
	}
	res := &verifier.Result{Verdict: verifier.VerdictSecure}
	p := NewValidating(dnsclient.NewMock(), fakeFactory(steps, res, nil, &calls), CutDiscoverySigner)

	// Act
	f, d := runValidating(t, p)

	// Assert
	if f.Status != signals.StatusPresent {
		t.Fatalf("status = %s, want present", f.Status)
	}
	if d.Queries != 3 || d.CacheHits != 2 {
		t.Fatalf("Queries, CacheHits = %d, %d, want 3, 2", d.Queries, d.CacheHits)
	}
	if d.CutDiscovery != "signer" {
		t.Fatalf("CutDiscovery = %q, want signer", d.CutDiscovery)
	}
	if len(d.CutFallback) != 1 || d.CutFallback[0] != "unsigned" {
		t.Fatalf("CutFallback = %v, want [unsigned]", d.CutFallback)
	}
	if !strings.Contains(strings.Join(f.Reasons, "\n"), "fell back to the label walk (unsigned)") {
		t.Fatalf("Reasons = %v, want the fallback named", f.Reasons)
	}
}

func TestValidate_CountsArePerDomain(t *testing.T) {
	// Arrange
	calls := 0
	steps := []verifier.StepEvent{step(verifier.StepQuery, "TXT"), step(verifier.StepQuery, "DS")}
	res := &verifier.Result{Verdict: verifier.VerdictSecure}
	p := NewValidating(dnsclient.NewMock(), fakeFactory(steps, res, nil, &calls), CutDiscoveryLabel)

	// Act
	_, first := runValidating(t, p)
	_, second := runValidating(t, p)

	// Assert
	if first.Queries != 2 || second.Queries != 2 {
		t.Fatalf("Queries = %d then %d, want 2 each", first.Queries, second.Queries)
	}
	if calls != 2 {
		t.Fatalf("factory called %d times, want once per domain", calls)
	}
	if len(second.CutFallback) != 0 {
		t.Fatalf("label walk without fallback: CutFallback %v", second.CutFallback)
	}
}

func TestValidate_ValidateErrorIsUnknown(t *testing.T) {
	// Arrange
	calls := 0
	steps := []verifier.StepEvent{step(verifier.StepQuery, "TXT")}
	p := NewValidating(dnsclient.NewMock(), fakeFactory(steps, nil, verifier.ErrResolver, &calls), CutDiscoveryLabel)

	// Act
	f, d := runValidating(t, p)

	// Assert
	if f.Status != signals.StatusUnknown || d.Verdict != "indeterminate" {
		t.Fatalf("status, verdict = %s, %q, want unknown, indeterminate", f.Status, d.Verdict)
	}
	if d.Queries != 1 || d.CutDiscovery != "label" {
		t.Fatalf("Queries, CutDiscovery = %d, %q, want 1, label", d.Queries, d.CutDiscovery)
	}
}

func TestValidate_FactoryErrorIsUnknown(t *testing.T) {
	// Arrange
	factory := func(func(verifier.StepEvent)) (Validator, error) { return nil, errors.New("boom") }
	p := NewValidating(dnsclient.NewMock(), factory, CutDiscoveryLabel)

	// Act
	f, _ := runValidating(t, p)

	// Assert
	if f.Status != signals.StatusUnknown || !strings.Contains(f.Reasons[0], "boom") {
		t.Fatalf("status %s, reasons %v, want unknown naming the error", f.Status, f.Reasons)
	}
}

func TestValidate_NoFactoryIsUnknown(t *testing.T) {
	// Arrange
	p := &Probe{DNS: dnsclient.NewMock(), Mode: ModeValidate}

	// Act
	f, _ := runValidating(t, p)

	// Assert
	if f.Status != signals.StatusUnknown {
		t.Fatalf("status = %s, want unknown", f.Status)
	}
}

func TestDetails_JSONFieldNames(t *testing.T) {
	// Arrange
	d := Details{
		Verdict:      "secure",
		ReasonCode:   "opt-out",
		CutDiscovery: "signer",
		CutFallback:  []string{"unsigned"},
		Queries:      4,
		CacheHits:    1,
	}

	// Act
	b, err := json.Marshal(d)

	// Assert
	if err != nil {
		t.Fatal(err)
	}
	want := `{"verdict":"secure","reason_code":"opt-out","cut_discovery":"signer","cut_fallback":["unsigned"],"queries":4,"cache_hits":1}`
	if string(b) != want {
		t.Fatalf("JSON = %s\nwant   %s", b, want)
	}
}

func TestParseCutDiscovery(t *testing.T) {
	cases := []struct {
		in      string
		want    verifier.CutDiscovery
		wantErr bool
	}{
		{"label", verifier.CutByLabel, false},
		{"signer", verifier.CutBySigner, false},
		{"", verifier.CutByLabel, false},
		{"Signer", 0, true},
		{"both", 0, true},
	}
	for _, tc := range cases {
		got, err := ParseCutDiscovery(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseCutDiscovery(%q) error = %v, wantErr %v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("ParseCutDiscovery(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
