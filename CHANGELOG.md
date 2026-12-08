# Changelog

All notable changes to mailsec-probe are recorded here, from v0.7.0 on.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project adheres to [Semantic Versioning](https://semver.org/).
Earlier releases are described in their
[GitHub release notes](https://github.com/shigeya/mailsec-probe/releases).

## [0.8.0] — 2026-12-08

The DNSSEC verifier can find zone cuts from the RRSIG signer names, and
the DNSSEC feature reports why a delegation is insecure or bogus as a
field. The JSON output gains fields in the DNSSEC details; none is
removed or renamed. With `--dns-server host[:port]` the verifier's UDP
queries wait less per attempt.

### Added

- `--dnssec-cut-discovery label|signer` (default `label`, as before).
  `signer` passes dnsdata-go's `WithCutDiscovery(CutBySigner)`: the
  verifier takes the zone that signed the answer from its RRSIG and asks
  for the DS at the zone cuts only, not at every label. The verdict is
  the same. When the answer is unsigned (an insecure domain, among
  others) it falls back to the label walk, and the DNSSEC reasons say so
  (`zone cuts: signer discovery fell back to the label walk (unsigned)`).
- New fields in the DNSSEC feature's `details` (validate mode; each
  omitted when empty):
  - `reason_code`: dnsdata-go's machine-readable cause of an Insecure or
    Bogus verdict (`no-ds`, `opt-out`, `ds-unsupported`, `ds-mismatch`,
    `sig-expired`, …), which was only in the reason text before.
  - `cut_discovery`: `label` or `signer`.
  - `cut_fallback`: why signer discovery fell back to the label walk,
    once per fallback (`unsigned`, `signer-mismatch`,
    `signer-not-ancestor`, `ds-chain`, `depth`).
  - `queries` and `cache_hits`: the verifier's lookups for the domain
    that went to the resolver, and those answered from the verifier
    cache.

### Changed

- With `--dns-server host[:port]`, the verifier's UDP queries use
  dnsdata-go's schedule: each attempt waits 2 s, up to three attempts
  per server, then TCP on truncation. Before, each attempt waited
  `--timeout` (10 s by default), so after one lost datagram the next
  was sent 10 s later. The per-domain deadline (twice `--timeout`) still
  bounds the whole query. DoH is unchanged.
- The DNSSEC probe builds a verifier per domain, so the step counts
  above are the domain's own; the verifier cache is still shared by the
  whole run (`--no-dnssec-cache` turns it off).

## [0.7.0] — 2026-12-08

The DNSSEC verifier moves from dnsdata-go v0.6.0 (the version in
mailsec-probe v0.6.0) to v0.19.0, which brings security fixes and verdict
fixes. The flags, the output format and the mapping of verdicts to
feature status are unchanged; some domains get a different DNSSEC status
where dnsdata-go fixed a verdict.

### Security

- A DNSKEY RRset is accepted only under the key matched by the parent's
  DS or a trust anchor, with its signature checked, and a DNSKEY only
  from the answer to the DNSKEY query (dnsdata-go v0.9.1). Before, forged
  data could validate Secure; it is now Bogus (`misconfigured`).
- An expired or not-yet-valid RRSIG makes the chain Bogus (dnsdata-go
  v0.7.0). Before, the validity window was not checked.

### Changed

- `github.com/shigeya/dnsdata-go` v0.6.0 → v0.19.0. The DNSSEC feature
  still validates with the default walk (the DS asked for at every
  label). What a report can show differently:
  - Names below a DNAME, and alias answers from recursive resolvers,
    validate; they were Bogus. Wildcard and empty non-terminal NODATA
    are `secure-nodata` (dnsdata-go v0.8.0).
  - Signatures by other signers over NSEC records with mixed-case next
    names verify (dnsdata-go v0.11.0), and RRsets whose members differ in
    length verify (dnsdata-go v0.7.0).
  - A CNAME or DNAME whose target is empty or the root is Bogus
    (`misconfigured`); it was `present` (Secure NODATA) or `unknown`
    (dnsdata-go v0.14.0).
  - A delegation whose DS RRset holds no DS of an algorithm and digest
    type dnsdata-go implements (for example only Ed448 DS records) is
    Insecure (`absent`); it was `misconfigured`, or `unknown` for an
    Ed448 DS (dnsdata-go v0.15.0).
  - A CNAME or DNAME synthesised from a wildcard needs the proof that
    the next closer name does not exist; without it the feature is
    `misconfigured` where it was `present` (dnsdata-go v0.16.0).
  - When a DoH query runs out of time, the `unknown` reason names
    dnsdata-go's chain timeout instead of a resolver error (dnsdata-go
    v0.15.0).
  - Names holding white space, `.`, `\` or octets above 0x7f are written
    with the RFC 1035 §5.1 escapes in `insecure_at`, `bogus_at` and the
    reasons (dnsdata-go v0.15.0). NSEC3 owner names in the reasons are
    lower case.
  - A malformed record in a response fails the query instead of
    crashing the run (dnsdata-go v0.13.1).
- With `--dns-server host[:port]`, the verifier's queries are sent over
  UDP up to three times per server, `--timeout` being the wait for each
  attempt; before, one datagram was sent and a lost one failed the query
  (dnsdata-go v0.13.0). The per-domain deadline still bounds the whole
  query.
- DESIGN §16, the contract mailsec-probe asks of dnsdata-go, matches
  dnsdata-go v0.19.0 (`Result.NegativeSOA`, `AliasStep.TTL` and
  `AliasStep.Wildcard`, the reason codes `opt-out` and `ds-unsupported`,
  the opt-in zone-cut discovery). mailsec-probe does not use them yet.
- Source files formatted with gofmt (no code changes).
