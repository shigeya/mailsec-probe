package cli

import (
	"context"
	"testing"

	"github.com/shigeya/dnsdata-go/resolver"
	"github.com/shigeya/dnsdata-go/verifier"
	"github.com/shigeya/mailsec-probe/internal/probe/dnsclient"
	"github.com/shigeya/mailsec-probe/internal/probe/dnssec"
)

// noResolver answers nothing; the tests only build verifiers.
var noResolver = verifier.ResolverFunc(func(context.Context, string, uint16) (resolver.Response, error) {
	return resolver.Response{}, nil
})

func validateOpts(cuts string) *rootOpts {
	return &rootOpts{dnssecMode: string(dnssec.ModeValidate), dnssecCutDiscovery: cuts}
}

func TestBuildDNSSECProbe_CutDiscovery(t *testing.T) {
	for _, cuts := range []string{"label", "signer"} {
		// Act
		p, err := buildDNSSECProbe(dnsclient.NewMock(), noResolver, validateOpts(cuts))

		// Assert
		if err != nil {
			t.Fatalf("%s: %v", cuts, err)
		}
		if p.CutDiscovery != cuts {
			t.Fatalf("CutDiscovery = %q, want %q", p.CutDiscovery, cuts)
		}
		if _, err := p.NewValidator(func(verifier.StepEvent) {}); err != nil {
			t.Fatalf("%s: NewValidator: %v", cuts, err)
		}
	}
}

func TestBuildDNSSECProbe_BadCutDiscovery(t *testing.T) {
	// Act
	_, err := buildDNSSECProbe(dnsclient.NewMock(), noResolver, validateOpts("both"))

	// Assert
	if err == nil {
		t.Fatal("want an error for --dnssec-cut-discovery both")
	}
}

func TestNewRoot_CutDiscoveryFlagDefault(t *testing.T) {
	// Act
	f := newRoot().PersistentFlags().Lookup("dnssec-cut-discovery")

	// Assert
	if f == nil || f.DefValue != "label" {
		t.Fatalf("flag = %+v, want default label", f)
	}
}
