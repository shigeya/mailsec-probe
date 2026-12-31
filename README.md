# mailsec-probe

Observe a domain's mail-security DNS records (SPF / DMARC / DKIM / MX /
MTA-STS / TLS-RPT / BIMI / DNSSEC) from the outside, and report each
feature's status, confidence, and structured details.

## Why

> "Does this domain enforce DMARC? Are they on MTA-STS yet? Which DKIM
> selector are they signing with? Is the zone DNSSEC-signed?"

`mailsec-probe` answers those questions in seconds, with a single
non-invasive scan that touches only DNS and (for MTA-STS) HTTPS — no
SMTP, no probing of the target's mail servers.

The output is JSON-first so it composes naturally with `jq`, CI scripts,
and follow-up tooling. A human-readable view is also provided.

## Install

Requires Go 1.22 or newer.

```bash
go install github.com/shigeya/mailsec-probe/cmd/mailsec-probe@latest
```

Or build from a clone:

```bash
git clone https://github.com/shigeya/mailsec-probe.git
cd mailsec-probe
go build ./cmd/mailsec-probe
./mailsec-probe example.com
```

## Quick start

```console
$ mailsec-probe cloudflare.com
cloudflare.com
├─ SPF        PRESENT       conf=0.95   qualifier=fail
├─ DMARC      PRESENT       conf=0.95   p=reject
├─ DKIM       PRESENT       conf=0.95   DKIM key(s) at: k1, krs, mandrill, s1, smtpapi
├─ MX         PRESENT       conf=1.00   4 MX record(s)
├─ MTA-STS    ABSENT        conf=0.90   no _mta-sts TXT and no HTTPS policy
├─ TLS-RPT    ABSENT        conf=0.90   no v=TLSRPTv1 TXT at _smtp._tls.cloudflare.com
├─ BIMI       PRESENT       conf=0.90   v=BIMI1
└─ DNSSEC     PRESENT       conf=1.00   DS present in parent zone
```

JSON output (for pipelines):

```bash
mailsec-probe -o json example.com | jq '.features[] | select(.status=="present") | .name'
```

Multiple domains run in parallel:

```bash
mailsec-probe -o json google.com cloudflare.com github.com > scan.json
```

## What it checks

| Feature   | DNS record                              | RFC | Notes                                                       |
|-----------|------------------------------------------|-----|-------------------------------------------------------------|
| SPF       | `TXT @ <domain>` starting with `v=spf1` | [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208) | Detects `-all`/`~all`/`?all`/`+all`, includes, redirect (`redirect=` without `all` is valid, §6.1) |
| DMARC     | `TXT @ _dmarc.<domain>`                  | [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489) | `p=`, `sp=`, `pct=`, `rua=`, `ruf=`, `aspf=`, `adkim=`      |
| DKIM      | `TXT @ <selector>._domainkey.<domain>`   | [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376) | Probes a curated selector list; honours `v=DKIM1; p=` revocations (§3.6.1) and revoked-wildcard patterns (see [docs/DKIM_SELECTORS.md](docs/DKIM_SELECTORS.md)) |
| MX        | `MX @ <domain>`                          | [RFC 5321 §5.1](https://www.rfc-editor.org/rfc/rfc5321#section-5.1), [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505) | Hosts sorted by preference; `MX 0 .` (null MX) is reported as absent with the explicit reason |
| MTA-STS   | `TXT @ _mta-sts.<domain>` + HTTPS policy | [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461) | Two-stage check; mode=enforce / testing / none              |
| TLS-RPT   | `TXT @ _smtp._tls.<domain>`              | [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460) | Reports `rua=` endpoint                                     |
| BIMI      | `TXT @ default._bimi.<domain>`           | [draft-ietf-dmarc-bimi](https://datatracker.ietf.org/doc/draft-ietf-dmarc-bimi/) | Reads `l=` (logo) and `a=` (VMC URI); does NOT validate VMC |
| DNSSEC    | DS / DNSKEY / RRSIG chain from the root  | [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033)–[4035](https://www.rfc-editor.org/rfc/rfc4035) (AD bit: [RFC 4035 §3.2.3](https://www.rfc-editor.org/rfc/rfc4035#section-3.2.3); DS: [RFC 4034 §5](https://www.rfc-editor.org/rfc/rfc4034#section-5)) | Default `--dnssec-mode validate`: on-the-wire chain validation via [`dnsdata-go`](https://github.com/shigeya/dnsdata-go), distinguishing SECURE / INSECURE / BOGUS. `--dnssec-mode ad-only` falls back to the legacy AD-bit + DS observation |
| STARTTLS  | `EHLO` + STARTTLS + TLS handshake on each MX:25 | [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207) | **Active**: opt-in via `--active`. Records TLS version, leaf cert subject/issuer/SANs/expiry, PKIX validity |
| DANE      | `TLSA @ _25._tcp.<mx>` matched against observed cert | [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698), [RFC 7672](https://www.rfc-editor.org/rfc/rfc7672) | **Active**: usage/selector/matching parsed; SHA-256 / SHA-512 of full-cert or SPKI checked against the cert returned during STARTTLS |

## How confidence works

Each feature returns a `Status` and a `Confidence` in `[0, 1]`:

- `present`  — record was found and parses cleanly
- `absent`   — no matching record was observed
- `unknown`  — observation failed (network, timeout, or a DNS failure such as SERVFAIL or REFUSED)
- `misconfigured` — record exists but contradicts itself, lacks required tags, or weakens protection (e.g. SPF `+all`, MTA-STS `mode=none`)

DKIM is the only feature where `absent` is heuristic: we can only
report "no key found at any of the N selectors we tried." Extend the
list with `--dkim-selector <name>` if you know the domain uses
something unusual. The DKIM probe also distinguishes RFC 6376
revocation (`v=DKIM1; p=`) from a live key, and recognises the
revoked-wildcard pattern used by e.g. `example.com`. See
[docs/DKIM_SELECTORS.md](docs/DKIM_SELECTORS.md) for the full
strategy and current limitations.

## DKIM selector strategy

DKIM keys live at `<selector>._domainkey.<domain>` and there is no DNS
mechanism to enumerate selectors. `mailsec-probe` bundles a curated list
covering Google Workspace, Microsoft 365, Amazon SES, Mandrill,
SendGrid, Mailgun, Postmark, Fastmail, ProtonMail, Zoho, MailerSend,
and common generic names (`default`, `selector1`, `s1`, `k1`, ...).

```bash
# add custom selectors
mailsec-probe --dkim-selector my-corp1 --dkim-selector my-corp2 example.com

# replace the embedded list entirely
mailsec-probe --dkim-selectors-file ./selectors.yaml example.com
```

The YAML format mirrors `rules/dkim_selectors.yaml`.

## Flags

```
-o, --output string                 output format: human|json|tsv  (default "human")
    --color string                  colour mode for human output: auto|always|never  (default "auto")
    --input string                  read additional domains from file (one per line, # comments); use "-" for stdin
    --stats                         append cross-domain statistics to the output
    --dns-server string             DNS server: host, host:port, or DoH URL (https://…). Default: DoH against the built-in provider list (Cloudflare/Google/Quad9), shared between probes and the DNSSEC verifier. Pass host[:port] to force UDP/TCP against a specific resolver
    --no-dkim                       skip the DKIM selector scan; DKIM appears as SKIPPED in output
    --dkim-selector strings         additional DKIM selector to probe (repeatable)
    --dkim-selectors-file string    override embedded DKIM selector list
    --dkim-concurrency int          max parallel DKIM selector lookups per domain (0 = built-in default 11)
    --no-spf-inference              disable SPF-driven DKIM selector inference
    --no-rua-check                  disable DMARC rua= HTTPS reachability HEAD checks
    --active                        enable active SMTP probes (STARTTLS + DANE) on each MX:25
    --smtp-port int                 SMTP port for --active probes (default 25)
    --smtp-timeout duration         per-MX SMTP probe timeout (default 10s)
    --ehlo-name string              EHLO name used during --active probes (default "mailsec-probe.local")
    --dnssec-mode string            DNSSEC strategy: ad-only|validate (default "validate")
    --dnssec-doh-provider strings   DoH provider URL (repeatable; overrides the built-in Cloudflare/Google/Quad9 list. Ignored when --dns-server is a DoH URL)
    --dnssec-cut-discovery string   how --dnssec-mode validate finds zone cuts: label (ask for DS at every label) or signer (follow RRSIG signer names, ask for DS at the cuts only) (default "label")
    --no-dnssec-cache               disable the in-memory verifier cache (root/TLD DNSKEY/DS reuse across a batch run)
    --timeout duration              per-domain observation timeout  (default 10s)
    --concurrency int               max parallel domains  (default 8)
    --include-raw                   include raw TXT/HTTPS bodies in output
-v, --verbose count                 -v info, -vv debug
```

## Batch scanning, TSV, and stats

For sweeping a list of domains, pass `--input <file>`. The file is one
domain per line; blank lines and `#` comments are ignored. Use `-` to
read from stdin. Positional arguments and `--input` are merged with
duplicates removed.

```bash
# scan a list and emit TSV (pipe to awk, jq, etc.)
mailsec-probe --input top500.txt -o tsv > scan.tsv

# add cross-domain stats at the end
mailsec-probe --input top500.txt --stats

# combine stdin + JSON wrap
cat domains.txt | mailsec-probe --input - -o json --stats > scan.json
```

TSV columns:

```
domain  feature  status  confidence  reason
```

`--stats` appends a per-feature summary (present / absent / misconfigured /
unknown counts and percentages). With `-o json --stats` the top-level
shape becomes `{"reports": [...], "stats": {...}}`; without `--stats`
the JSON shape is unchanged from earlier versions (a single object for
one domain, an array for many).

## Active mode (`--active`)

By default `mailsec-probe` only reads DNS and a single HTTPS file
(MTA-STS). With `--active` it additionally opens TCP connections to
each MX host on port 25 and talks SMTP up to and including the TLS
handshake:

```console
$ mailsec-probe --active nlnetlabs.nl
nlnetlabs.nl
├─ SPF        PRESENT       conf=0.95   qualifier=softfail, 2 includes
├─ DMARC      PRESENT       conf=0.95   p=none, rua
├─ DKIM       PRESENT       conf=0.95   default, google (rsa 1024-bit)
├─ MX         PRESENT       conf=1.00   10 mxext1.mailbox.org, 10 mxext2.mailbox.org, +1 more
├─ STARTTLS   PRESENT       conf=0.90   3/3 MX STARTTLS, 3/3 PKIX-valid (TLS 1.3)
├─ DANE       PRESENT       conf=0.95   3/3 MX have TLSA, 3/3 validate
├─ MTA-STS    ABSENT        conf=0.90   no _mta-sts TXT and no HTTPS policy
├─ TLS-RPT    ABSENT        conf=0.90   no v=TLSRPTv1 TXT at _smtp._tls.nlnetlabs.nl
├─ BIMI       ABSENT        conf=0.85   no v=BIMI1 TXT at default._bimi.nlnetlabs.nl
└─ DNSSEC     PRESENT       conf=1.00   DS + AD
```

The active probe:

- never sends mail
- identifies itself in the EHLO greeting (default `mailsec-probe.local`,
  override with `--ehlo-name`)
- uses a tight per-MX timeout (10 s default)
- only ever connects once per MX, even when multiple A records exist
- reports cert chain summary (subject, issuer, SANs, NotAfter, PKIX validity)
- compares each TLSA record at `_25._tcp.<mx>` against the live cert
  using SHA-256 / SHA-512 over the full certificate or the SPKI

Active mode requires outbound TCP :25 to work. Many residential
networks and CI runners block it; in those environments STARTTLS will
come back as `UNKNOWN`, and so will DANE for a domain that publishes
TLSA, as there is no certificate to compare. An MX that cannot be reached
is never counted against the domain.

## DNS transport and DoH

By default `mailsec-probe` sends **every** DNS query (probes and DNSSEC
chain validation alike) over DoH, sharing one HTTP/2 connection so the
~42 DKIM selector lookups for a single domain multiplex alongside
chain-validation queries. The default provider list is:

1. Cloudflare — `https://cloudflare-dns.com/dns-query`
2. Google — `https://dns.google/dns-query`
3. Quad9 — `https://dns.quad9.net/dns-query`

Failover is **sequential**: each provider gets up to 10 s before the
next is tried. That makes the first entry the one that dominates
wall time, so it is worth choosing it deliberately.

Performance impact: switching the probe path to DoH (and sharing the
client with the verifier) made a 10-domain `--dkim` batch run roughly
**7× faster** on a Tailscale-fronted environment in our measurements
(4.5 s → 0.6 s). The biggest win is on DKIM-miss-everywhere domains
where the old default sent ~42 UDP queries through the system resolver
hop; over multiplexed DoH that becomes one TLS handshake plus near-
parallel queries.

### Why this order

- **Cloudflare first.** Cloudflare's anycast PoP footprint is the
  most evenly distributed worldwide. From most geographies — and in
  particular from Asia/Pacific — its tail-latency distribution is more
  predictable than Google's, which can vary noticeably with the ISP's
  upstream peering. Cloudflare also publishes a no-logging-beyond-24h
  policy that is acceptable as a generic default.
- **Google second.** Google's DoH is highly reliable and has effectively
  unlimited capacity, but the path to it varies by route announcement.
  Keeping it as a fallback gives a strong second option without paying
  the route variance on every query.
- **Quad9 last.** Quad9 applies a malicious-domain block list and
  returns `NXDOMAIN` for filtered names. For a chain validator this
  can surface as a spurious `INSECURE` or `NXDOMAIN` verdict on the
  rare domain Quad9 has chosen to filter. Using Quad9 only after both
  upstream-faithful resolvers have failed avoids this in the common
  case while keeping a third source for resilience.

### Choosing the transport

`--dns-server` decides what transport every probe uses:

| `--dns-server` value | Probes | DNSSEC verifier |
|---|---|---|
| unset (default) | DoH (Cloudflare → Google → Quad9) | DoH (same client, shared HTTP/2 connection) |
| `host[:port]` | UDP/TCP against that host | Authoritative UDP/TCP against that host |
| `https://…` | DoH against that URL | DoH against the same URL (shared client) |

So:

- **Most users:** no flag needed. DoH is the default.
- **Pin to one provider** (e.g. lowest p99 for your region): pass
  `--dnssec-doh-provider https://cloudflare-dns.com/dns-query`. The
  flag repeats; the first value listed is tried first. (It is named
  `--dnssec-doh-provider` for historical reasons — it now controls the
  DoH list for all probes.)
- **Split-horizon DNS / internal mirror / air-gapped lab:** pass a
  classic `host[:port]` to `--dns-server`. UDP/TCP is used and no DoH
  provider is consulted. The DNSSEC verifier's queries keep
  `dnsdata-go`'s UDP schedule: each datagram waits 2 s for a reply and
  is sent up to three times, then TCP is tried on truncation; the
  per-domain `--timeout` bounds the whole query.
- **Custom DoH URL** (lab proxy, corporate DoH endpoint): pass it as
  `--dns-server https://…`. In this case `--dnssec-doh-provider` is
  ignored — the verifier piggybacks on the same URL.

```bash
# Default: DoH everywhere, no flag needed
mailsec-probe example.com

# Force Cloudflare only
mailsec-probe --dnssec-doh-provider https://cloudflare-dns.com/dns-query example.com

# Use a corporate internal UDP resolver for everything
mailsec-probe --dns-server 10.0.0.53 example.com

# Use a lab DoH proxy
mailsec-probe --dns-server https://doh.lab.internal/dns-query example.com
```

The provider rationale above is also documented in `dnsdata-go`'s
`resolver/doh` package doc, which is the source of truth for the
ordering.

## Exit codes

- `0` — all domains observed (regardless of feature presence)
- `1` — at least one domain failed observation outright (DNS unreachable etc.)
- `2` — invalid flags or arguments

## Ethics

`mailsec-probe` is non-invasive by design:

- DNS queries and a single HTTPS GET to `https://mta-sts.<domain>/.well-known/mta-sts.txt`. Nothing else.
- No SMTP connections, no STARTTLS probes, no authentication attempts.
- User-Agent identifies itself honestly as `mailsec-probe/<version>`.
- DKIM public keys and other raw records are omitted from output unless
  you opt in with `--include-raw`.

## Design

- [DESIGN.md](DESIGN.md) — product spec and phase roadmap
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — internal layering, type
  contracts, and how to add a new probe
- [docs/DKIM_SELECTORS.md](docs/DKIM_SELECTORS.md) — DKIM strategy
  rationale and limits
- [CLAUDE.md](CLAUDE.md) — developer guide

The high-level layering is:

```
probes  ->  signals (neutral observations)  ->  classifier  ->  Feature{status, confidence, details}
```

Probes never make value judgments; the classifier turns signals into
features.

## Testing

```bash
go test ./...                            # unit + golden tests (no network)
go test -tags integration ./...          # also exercises real DNS / HTTPS
```

The integration tests query a small set of well-known domains
(google.com, cloudflare.com, example.com) and assert the *shape* of
their mail-security setup rather than exact values, so they tolerate
the upstream operators rotating records.

## Phase

Currently **Phase 3.0** (v0.10.0), with
[`dnsdata-go`](https://github.com/shigeya/dnsdata-go) v0.25.0 as the DNSSEC
verifier; an MTA-STS policy behind a redirect no longer counts. The v0.9.0, v0.8.2 and v0.8.1 releases
are security releases. With v0.9.0 a
failed lookup and a host that cannot be reached are `unknown`. The v0.8.0
release added `--dnssec-cut-discovery label|signer`, and the DNSSEC
feature's details carry `reason_code` (why a delegation is insecure or
bogus, e.g. `opt-out`), `cut_discovery`, `cut_fallback` and the
verifier's `queries` / `cache_hits` for the domain. See
[CHANGELOG.md](CHANGELOG.md).

Highlights of the v0.6.0 release:

- **DoH default transport** — every probe (SPF/DMARC/DKIM/MX/MTA-STS/
  TLS-RPT/BIMI/DNSSEC) now flows over DoH by default, sharing one
  HTTP/2 connection with the DNSSEC chain verifier. `--dns-server`
  accepts a DoH URL (`https://…`) or a classic `host[:port]` to fall
  back to UDP/TCP. Measured ~7× speedup for `--dkim` batch runs.
- **DKIM scanning on by default** — `--no-dkim` skips it, mirroring
  the pre-v0.5.0 behaviour. Combined with the DoH transport the
  worst-case ~42-selector miss-everywhere scan finishes in ~150 ms
  per domain.
- **DNSSEC chain validation** — `--dnssec-mode validate` (default) performs
  full on-the-wire DS / DNSKEY / RRSIG chain validation from the root via
  [`dnsdata-go`](https://github.com/shigeya/dnsdata-go), distinguishing
  SECURE / INSECURE / BOGUS. The verifier consumes the same DoH client
  as the probes (see above). `--dnssec-mode ad-only` preserves the
  legacy AD-bit + DS observation from Phase 1.0–2.5.

  See the [DNS transport and DoH](#dns-transport-and-doh) section
  below for the rationale and tuning advice.

Phase 2.5 adds:

- **Batch input** — `--input <file>` (one domain per line; `-` for stdin).
  Merged with positional args, duplicates removed.
- **TSV output** — `--output tsv`. One row per (domain, feature).
- **Cross-domain stats** — `--stats` appends a per-feature summary
  (present / absent / misconfigured / unknown). With `-o json --stats`
  the JSON shape becomes `{"reports": [...], "stats": {...}}`.

Phase 2.0 adds the `--active` SMTP probe set:

- **STARTTLS** — connect to each MX on :25, EHLO, STARTTLS, observe
  TLS version and certificate chain
- **DANE / TLSA** — look up TLSA at `_25._tcp.<mx>` and match against
  the cert presented during STARTTLS (Usage/Selector/MatchingType
  combinations 0/0, 1/1, 1/2)

See the [Active mode](#active-mode---active) section above for usage.

Phase 1.5 adds:

- **SPF → DKIM selector inference** (`--no-spf-inference` to disable):
  when SPF includes a recognised provider (Google Workspace, Microsoft
  365, Amazon SES, Mailgun, SendGrid, Mandrill, Postmark, Fastmail,
  ProtonMail, Zoho, MailerSend, ...), provider-specific DKIM
  selectors are added to the probe set per domain.
- **MTA-STS ↔ MX consistency** check: actual MX records are matched
  against the policy's `mx:` patterns (including `*.suffix`
  wildcards). A mismatch downgrades the verdict to *misconfigured*.
- **DMARC rua reachability** (`--no-rua-check` to disable): HTTPS rua
  endpoints get a HEAD request; `mailto:` endpoints are noted but
  never probed (out of scope by design).

Out of scope:

- BIMI VMC (Verified Mark Certificate) validation
- TLSA Usage 0/2 (trust-anchor) semantics — Phase 2.0 validates Usage 3
  (DANE-EE) precisely; trust-anchor records are observed but treated
  the same as DANE-EE for the matching check

## License

MIT. See [LICENSE](LICENSE).

## Acknowledgements

The design, implementation, and documentation in this repository were
produced in collaboration with [Claude](https://www.anthropic.com/claude)
models (Claude Opus 4.6, 4.7, 4.8, 5 and 5.5, and Claude Fable 5) running
inside [Claude Code](https://www.anthropic.com/claude-code).
