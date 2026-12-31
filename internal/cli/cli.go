// Package cli wires probes, output formatters, and cobra commands into
// the mailsec-probe binary.
package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"

	"github.com/shigeya/dnsdata-go/resolver/auth"
	"github.com/shigeya/dnsdata-go/resolver/doh"
	"github.com/shigeya/dnsdata-go/verifier"

	"github.com/shigeya/mailsec-probe/internal/classifier"
	"github.com/shigeya/mailsec-probe/internal/output"
	"github.com/shigeya/mailsec-probe/internal/probe/bimi"
	"github.com/shigeya/mailsec-probe/internal/probe/dkim"
	"github.com/shigeya/mailsec-probe/internal/probe/dmarc"
	"github.com/shigeya/mailsec-probe/internal/probe/dnsclient"
	"github.com/shigeya/mailsec-probe/internal/probe/dnssec"
	"github.com/shigeya/mailsec-probe/internal/probe/mtasts"
	"github.com/shigeya/mailsec-probe/internal/probe/mtatls"
	"github.com/shigeya/mailsec-probe/internal/probe/mx"
	"github.com/shigeya/mailsec-probe/internal/probe/spf"
	"github.com/shigeya/mailsec-probe/internal/probe/tlsrpt"
	"github.com/shigeya/mailsec-probe/internal/signals"
)

// Version is overwritten at build time via -ldflags.
var Version = "0.10.0"

// Exit codes:
//
//	0 — every domain was observed (regardless of feature presence)
//	1 — at least one domain failed observation outright
//	2 — invalid flags or arguments
const (
	// exitOK = 0 is implicit (no os.Exit call).
	exitObservationErr = 1
	exitUsageErr       = 2
)

// Execute runs the root command and exits with the appropriate code.
func Execute() {
	root := newRoot()
	err := root.Execute()
	if err != nil {
		if ec, ok := err.(*exitCodeErr); ok {
			os.Exit(ec.code)
		}
		fmt.Fprintf(os.Stderr, "mailsec-probe: %v\n", err)
		os.Exit(exitUsageErr)
	}
}

// exitCodeErr is returned by RunE to request a specific non-zero exit
// without printing an error message (the formatted report was already
// written to stdout).
type exitCodeErr struct{ code int }

func (e *exitCodeErr) Error() string { return fmt.Sprintf("exit %d", e.code) }

type rootOpts struct {
	outputFmt          string
	color              string
	dnsServer          string
	dkimSelectors      []string
	dkimSelFile        string
	noSPFInference     bool
	noDKIM             bool
	noRUACheck         bool
	active             bool
	smtpPort           int
	smtpTimeout        time.Duration
	ehloName           string
	inputFile          string
	stats              bool
	timeout            time.Duration
	concurrency        int
	dkimConcurrency    int
	includeRaw         bool
	verbose            int
	dnssecMode         string
	dnssecDOHProviders []string
	dnssecCutDiscovery string
	noDNSSECCache      bool
}

func newRoot() *cobra.Command {
	opts := &rootOpts{
		outputFmt:   "human",
		color:       "auto",
		timeout:     10 * time.Second,
		concurrency: 8,
		smtpPort:    25,
		smtpTimeout: 10 * time.Second,
		ehloName:    "mailsec-probe.local",
		dnssecMode:  string(dnssec.ModeValidate),

		dnssecCutDiscovery: dnssec.CutDiscoveryLabel,
	}

	cmd := &cobra.Command{
		Use:           "mailsec-probe <domain> [domain...]",
		Short:         "Observe mail-security DNS records (SPF/DMARC/DKIM/MX/MTA-STS/TLS-RPT/BIMI/DNSSEC)",
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.ArbitraryArgs, // accept zero args when --input is given
		RunE: func(cmd *cobra.Command, args []string) error {
			setupLogger(opts.verbose)
			return run(cmd.Context(), opts, args)
		},
	}

	pf := cmd.PersistentFlags()
	pf.StringVarP(&opts.outputFmt, "output", "o", opts.outputFmt, "output format: human|json|tsv")
	pf.StringVar(&opts.color, "color", opts.color, "colour mode for human output: auto|always|never")
	pf.StringVar(&opts.dnsServer, "dns-server", "", "DNS server to query. Accepts host, host:port, or a DoH URL (https://…). Default (unset): DoH against the built-in provider list (Cloudflare/Google/Quad9), one HTTP/2 connection shared between probes and the DNSSEC verifier. Pass a host[:port] to force classic UDP/TCP against a specific recursive resolver (split-horizon DNS, internal mirror, captive lab)")
	pf.StringSliceVar(&opts.dkimSelectors, "dkim-selector", nil, "additional DKIM selector to probe (repeatable)")
	pf.StringVar(&opts.dkimSelFile, "dkim-selectors-file", "", "override the embedded DKIM selector list with this YAML file")
	pf.BoolVar(&opts.noSPFInference, "no-spf-inference", false, "disable SPF-driven DKIM selector inference")
	pf.BoolVar(&opts.noDKIM, "no-dkim", false, "skip the DKIM selector scan (~42 selectors per domain). DKIM appears as SKIPPED in the output. On since the DoH default transport made the worst-case latency negligible; this flag exists for batch runs that do not need DKIM coverage")
	pf.BoolVar(&opts.noRUACheck, "no-rua-check", false, "disable DMARC rua= HTTPS reachability HEAD checks")
	pf.BoolVar(&opts.active, "active", false, "enable active SMTP probes (STARTTLS + DANE). Connects to each MX on TCP 25")
	pf.IntVar(&opts.smtpPort, "smtp-port", opts.smtpPort, "SMTP port for --active probes")
	pf.DurationVar(&opts.smtpTimeout, "smtp-timeout", opts.smtpTimeout, "per-MX SMTP probe timeout")
	pf.StringVar(&opts.ehloName, "ehlo-name", opts.ehloName, "name used in our EHLO greeting during --active probes")
	pf.StringVar(&opts.inputFile, "input", "", "read additional domains from this file (one per line, # comments). Use \"-\" for stdin")
	pf.BoolVar(&opts.stats, "stats", false, "append a cross-domain statistics block to the output")
	pf.DurationVar(&opts.timeout, "timeout", opts.timeout, "per-domain observation timeout")
	pf.IntVar(&opts.concurrency, "concurrency", opts.concurrency, "max parallel domains")
	pf.IntVar(&opts.dkimConcurrency, "dkim-concurrency", 0, "max parallel DKIM selector lookups per domain (0 = built-in default)")
	pf.BoolVar(&opts.includeRaw, "include-raw", false, "include raw TXT/HTTPS bodies in the output")
	pf.CountVarP(&opts.verbose, "verbose", "v", "increase verbosity (-v info, -vv debug)")
	pf.StringVar(&opts.dnssecMode, "dnssec-mode", opts.dnssecMode, "DNSSEC strategy: ad-only|validate")
	pf.StringSliceVar(&opts.dnssecDOHProviders, "dnssec-doh-provider", nil, "DoH provider URL for --dnssec-mode validate (repeatable; default: Cloudflare, Google, Quad9)")
	pf.StringVar(&opts.dnssecCutDiscovery, "dnssec-cut-discovery", opts.dnssecCutDiscovery, "how --dnssec-mode validate finds zone cuts: label (ask for DS at every label) or signer (follow RRSIG signer names, ask for DS at the cuts only)")
	pf.BoolVar(&opts.noDNSSECCache, "no-dnssec-cache", false, "disable the in-memory verifier cache (root/TLD DNSKEY/DS reuse). Useful for cold-path measurement or to defeat caching across batch runs")

	return cmd
}

func setupLogger(v int) {
	level := slog.LevelWarn
	switch {
	case v >= 2:
		level = slog.LevelDebug
	case v == 1:
		level = slog.LevelInfo
	}
	h := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})
	slog.SetDefault(slog.New(h))
}

func run(ctx context.Context, opts *rootOpts, args []string) error {
	fileDomains, err := readDomainsFile(opts.inputFile)
	if err != nil {
		return err
	}
	domains := mergeDomains(args, fileDomains)
	if len(domains) == 0 {
		return fmt.Errorf("no domains supplied (pass as args or via --input)")
	}

	dnsCli, verifierResolver, err := buildTransports(opts)
	if err != nil {
		return fmt.Errorf("init DNS transports: %w", err)
	}

	probes, err := buildProbes(dnsCli, verifierResolver, opts)
	if err != nil {
		return err
	}
	runner := classifier.New(probes...)

	reports := make([]signals.Report, len(domains))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(opts.concurrency)
	for i, d := range domains {
		g.Go(func() error {
			rctx, cancel := context.WithTimeout(gctx, opts.timeout*2)
			defer cancel()
			reports[i] = runner.Run(rctx, d)
			return nil
		})
	}
	_ = g.Wait()

	switch opts.outputFmt {
	case "json":
		if err := output.WriteJSON(os.Stdout, reports, opts.stats); err != nil {
			return err
		}
	case "tsv":
		if err := output.WriteTSV(os.Stdout, reports); err != nil {
			return err
		}
		if opts.stats {
			if err := output.WriteStatsTSV(os.Stdout, reports); err != nil {
				return err
			}
		}
	case "human", "":
		colorizer := output.NewColorizer(output.ColorMode(opts.color), os.Stdout)
		if err := output.WriteHumanColored(os.Stdout, reports, colorizer); err != nil {
			return err
		}
		if opts.stats {
			if err := output.WriteStatsHumanColored(os.Stdout, reports, colorizer); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unknown output format %q (want human|json|tsv)", opts.outputFmt)
	}

	if anyDomainFailed(reports) {
		return &exitCodeErr{code: exitObservationErr}
	}
	return nil
}

// anyDomainFailed reports whether any report represents a complete
// observation failure (every feature unknown, or a top-level error).
func anyDomainFailed(reports []signals.Report) bool {
	for _, r := range reports {
		if len(r.Errors) > 0 || len(r.Features) == 0 {
			return true
		}
		allUnknown := true
		for _, f := range r.Features {
			if f.Status != signals.StatusUnknown {
				allUnknown = false
				break
			}
		}
		if allUnknown {
			return true
		}
	}
	return false
}

// buildTransports constructs the probe-side DNS client and the
// verifier-side resolver, sharing one *doh.Client whenever DoH is in
// use so HTTP/2 multiplex covers probe queries (~40 DKIM selectors per
// domain) and chain-validation queries together over a single TCP/TLS
// connection.
//
// Dispatch:
//   - --dns-server https://…  → DoH everywhere, shared client at that URL
//   - --dns-server host[:port] → UDP for probes (miekg/dns), auth client for verifier — used when the operator wants a specific recursive resolver (split-horizon DNS, an internal mirror, a captive lab)
//   - --dns-server "" (default) → DoH everywhere, shared client at the default provider list (Cloudflare → Google → Quad9). --dnssec-doh-provider overrides the provider list when set
//
// When --dns-server is a DoH URL, --dnssec-doh-provider is ignored
// because the verifier piggybacks on the same URL; a debug-level log
// records that fact.
func buildTransports(opts *rootOpts) (dnsclient.Client, verifier.Resolver, error) {
	if dnsclient.IsDoHURL(opts.dnsServer) {
		if len(opts.dnssecDOHProviders) > 0 {
			slog.Debug("--dnssec-doh-provider ignored because --dns-server is a DoH URL")
		}
		dohClient := doh.NewClient(doh.WithProviders(opts.dnsServer))
		return dnsclient.NewDoH(dohClient),
			verifier.ResolverFunc(dohClient.Resolve),
			nil
	}
	if opts.dnsServer == "" {
		dohOpts := []doh.Option{}
		if len(opts.dnssecDOHProviders) > 0 {
			dohOpts = append(dohOpts, doh.WithProviders(opts.dnssecDOHProviders...))
		}
		dohClient := doh.NewClient(dohOpts...)
		return dnsclient.NewDoH(dohClient),
			verifier.ResolverFunc(dohClient.Resolve),
			nil
	}
	// Explicit non-URL --dns-server: classic UDP for probes, auth for verifier.
	dnsCli, err := dnsclient.New(dnsclient.Config{
		Server:  opts.dnsServer,
		Timeout: opts.timeout,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("init DNS client: %w", err)
	}
	// The auth client keeps its own UDP schedule (each attempt waits
	// auth.DefaultTimeout, auth.DefaultUDPAttempts attempts per server);
	// the per-domain context deadline bounds the whole query.
	c := auth.NewClient(auth.WithServers(opts.dnsServer))
	return dnsCli, verifier.ResolverFunc(c.Resolve), nil
}

func buildProbes(dnsCli dnsclient.Client, vresolver verifier.Resolver, opts *rootOpts) ([]classifier.Probe, error) {
	var dkimProbeProbe classifier.Probe
	if opts.noDKIM {
		// --no-dkim opts out of selector scanning. Emit a stub probe
		// so the human / json / tsv output still shows a DKIM row
		// that makes the skip explicit. Otherwise DKIM runs by
		// default — the DoH transport keeps the worst-case ~42
		// selector scan under ~150 ms per domain.
		dkimProbeProbe = skippedDKIMProbe{}
	} else {
		var dkimSelectorsYAML []byte
		if opts.dkimSelFile != "" {
			b, err := os.ReadFile(opts.dkimSelFile)
			if err != nil {
				return nil, fmt.Errorf("read DKIM selectors file: %w", err)
			}
			dkimSelectorsYAML = b
		}
		// Load (possibly overridden) base selectors, then append --dkim-selector.
		baseSel, err := dkim.LoadSelectors(dkimSelectorsYAML)
		if err != nil {
			return nil, err
		}
		merged := append(append([]string{}, baseSel...), opts.dkimSelectors...)
		dp, err := dkim.New(dnsCli, mergedAsExtras(merged), opts.includeRaw)
		if err != nil {
			return nil, err
		}
		// dkim.New re-loaded the embedded set; rewrite Selectors with the
		// user-controlled merged list so --dkim-selectors-file actually wins.
		dp.Selectors = dedupe(merged)
		if opts.noSPFInference {
			dp.EnableInference = false
		}
		if opts.dkimConcurrency > 0 {
			dp.Concurrency = opts.dkimConcurrency
		}
		dkimProbeProbe = dp
	}

	dmarcProbe := dmarc.New(dnsCli, opts.includeRaw)
	if opts.noRUACheck {
		dmarcProbe.EnableRUACheck = false
	}

	dnssecProbe, err := buildDNSSECProbe(dnsCli, vresolver, opts)
	if err != nil {
		return nil, err
	}

	probes := []classifier.Probe{
		spf.New(dnsCli, opts.includeRaw),
		dmarcProbe,
		dkimProbeProbe,
		mx.New(dnsCli),
		mtasts.New(dnsCli, opts.includeRaw),
		tlsrpt.New(dnsCli, opts.includeRaw),
		bimi.New(dnsCli, opts.includeRaw),
		dnssecProbe,
	}

	if opts.active {
		mtatlsProbe := mtatls.New(dnsCli)
		mtatlsProbe.Port = opts.smtpPort
		mtatlsProbe.OurName = opts.ehloName
		mtatlsProbe.Dialer = mtatls.NewDialer(opts.smtpTimeout)
		probes = append(probes, mtatlsProbe)
	}

	return probes, nil
}

// buildDNSSECProbe assembles the DNSSEC probe according to opts.
//
// ad-only mode: legacy AD-bit + DS observation via dnsCli.
//
// validate mode: chain validation via dnsdata-go. The resolver is the
// authoritative-DNS client when --dns-server is set, else the DoH
// client (Cloudflare → Google → Quad9 by default; see
// dnsdata-go/resolver/doh package doc for the rationale).
func buildDNSSECProbe(dnsCli dnsclient.Client, vresolver verifier.Resolver, opts *rootOpts) (*dnssec.Probe, error) {
	mode := dnssec.Mode(opts.dnssecMode)
	switch mode {
	case dnssec.ModeADOnly, "":
		return dnssec.New(dnsCli), nil
	case dnssec.ModeValidate:
		cuts, err := dnssec.ParseCutDiscovery(opts.dnssecCutDiscovery)
		if err != nil {
			return nil, fmt.Errorf("--dnssec-cut-discovery: %w", err)
		}
		newValidator := buildVerifier(vresolver, cuts, opts)
		if _, err := newValidator(nil); err != nil {
			return nil, fmt.Errorf("build DNSSEC verifier: %w", err)
		}
		return dnssec.NewValidating(dnsCli, newValidator, opts.dnssecCutDiscovery), nil
	default:
		return nil, fmt.Errorf("--dnssec-mode: unknown value %q (want ad-only|validate)", opts.dnssecMode)
	}
}

// buildVerifier returns the function the DNSSEC probe calls once per
// domain to get a [verifier.Verifier] over a pre-constructed
// [verifier.Resolver] (built by [buildTransports]), finding zone cuts
// as cuts says and handing its steps to the probe's counter. A
// Verifier is cheap to build; one per domain keeps the step counts of
// domains validated in parallel apart.
//
// An in-memory verifier cache is shared by all of them by default: it
// makes --input batch runs reuse the root and TLD DNSKEY / DS rrsets
// across every domain, and has no observable effect on single-domain
// runs beyond a negligible Map allocation. The cache lives for one CLI
// invocation; nothing persists to disk. Pass --no-dnssec-cache to opt
// out (e.g. to measure cold-path behaviour or to ensure each domain
// re-walks the full chain).
func buildVerifier(resolver verifier.Resolver, cuts verifier.CutDiscovery, opts *rootOpts) dnssec.NewValidatorFunc {
	base := []verifier.Option{
		verifier.WithResolver(resolver),
		verifier.WithCutDiscovery(cuts),
	}
	if !opts.noDNSSECCache {
		base = append(base, verifier.WithCache(verifier.NewMemoryCache()))
	}
	return func(onStep func(verifier.StepEvent)) (dnssec.Validator, error) {
		vopts := append(append([]verifier.Option{}, base...), verifier.WithStepHandler(onStep))
		return verifier.NewVerifier(vopts...)
	}
}

// skippedDKIMProbe is the stub used when --no-dkim is set. It emits a
// single Feature with Status=skipped so downstream formatters can show
// "DKIM was not scanned" without special-casing the absence of a probe.
// No DNS lookups are issued.
type skippedDKIMProbe struct{}

// skippedDKIMDetails carries a Summary() so the human formatter prints
// a clear "scan disabled" note in the detail column.
type skippedDKIMDetails struct {
	Reason string `json:"reason"`
}

// Summary implements output.Summarizer.
func (d skippedDKIMDetails) Summary() string {
	if d.Reason != "" {
		return d.Reason
	}
	return "scan disabled"
}

// Name implements classifier.Probe.
func (skippedDKIMProbe) Name() string { return "dkim" }

// Run implements classifier.Probe. It returns immediately with a
// skipped Feature; no DNS work is performed.
//
// Reasons is left empty so the human formatter's "reason  |  summary"
// concatenation does not double-print the same disabled-by-flag note.
// The JSON consumer can still infer skip semantics from Status alone.
func (skippedDKIMProbe) Run(_ context.Context, _ string) []signals.Feature {
	return []signals.Feature{{
		Name:       "dkim",
		Status:     signals.StatusSkipped,
		Confidence: 0,
		Details:    skippedDKIMDetails{Reason: "DKIM scan disabled (--no-dkim)"},
	}}
}

// mergedAsExtras is a tiny adapter: dkim.New treats its second arg as
// "extras to append on top of the embedded base". When the caller has
// already merged a custom base, we pass that as extras and overwrite
// Selectors after construction.
func mergedAsExtras(s []string) []string { return s }

func dedupe(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
