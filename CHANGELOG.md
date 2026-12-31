# Changelog

All notable changes to mailsec-probe are recorded here, from v0.7.0 on.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project adheres to [Semantic Versioning](https://semver.org/).
Earlier releases are described in their
[GitHub release notes](https://github.com/shigeya/mailsec-probe/releases).

## [0.10.0] — 2026-12-31

An MTA-STS policy behind a redirect does not count any more, and dnsdata-go
moves from v0.24.0 to v0.25.0. The status of some domains can change, hence a
minor release. The flags and the output format are unchanged.

### Fixed

- An MTA-STS policy behind an HTTP redirect was read and reported as that of the
  domain. Redirects are not followed any more, as RFC 8461 §3.3 requires: with
  a `_mta-sts` TXT record such a domain is `misconfigured`, not `present`, and
  the details have the HTTP status. Affects every version through v0.9.0.

### Changed

- `github.com/shigeya/dnsdata-go` v0.24.0 → v0.25.0. In validate mode, a
  signature that expires more than 68 years from now is not valid, and records
  that are malformed or not of class IN take no part in the validation. The
  [changelog of dnsdata-go](https://github.com/shigeya/dnsdata-go/blob/v0.25.0/CHANGELOG.md)
  has the details.

## [0.9.0] — 2026-12-29

A security release: dnsdata-go moves from v0.22.0 to v0.24.0, whose DNSSEC
validation no longer uses a key that its zone has revoked, and what a probed
domain publishes can no longer send control characters to the terminal. A
lookup that fails, and a host that cannot be reached, are `unknown` and no
longer reported as a fact about the domain, hence a minor release. The flags
and the output format are unchanged.

### Security

- The DNSSEC status of a domain could be `present` for data signed with a key
  that the zone has revoked but still publishes. The changelog of
  [dnsdata-go 0.24.0](https://github.com/shigeya/dnsdata-go/blob/v0.24.0/CHANGELOG.md)
  and its security advisory describe the flaw. Affects v0.3.0 through v0.8.2,
  except with `--dnssec-mode ad-only`, which does not use the verifier.
- The human and TSV formats write control characters in what a probed domain
  publishes as `\DDD`. Before, they were written as they are. JSON is not
  concerned. Affects every version through v0.8.2.

### Fixed

- DANE was always `absent` over DoH, the default. Affects v0.6.0 through
  v0.8.2.
- A DNS failure such as SERVFAIL or REFUSED was reported as an absent record.
  The feature is now `unknown`.
- A host that could not be reached was reported as `misconfigured`. STARTTLS,
  DANE and MTA-STS are now `unknown` when an MX or the policy host does not
  answer, unless something wrong was seen at another one. A policy host that
  does not exist, or whose certificate is not valid, is still
  `misconfigured`.
- A TXT record with a tab or another unprintable octet was read wrongly, and a
  null MX was reported as no MX records over DoH.

### Changed

- `github.com/shigeya/dnsdata-go` v0.22.0 → v0.24.0. In validate mode, a
  domain whose only valid signatures are by a revoked key is `misconfigured`.

## [0.8.2] — 2026-12-27

A security release: dnsdata-go moves from v0.21.0 to v0.22.0, which limits the
work that DNS responses can ask of its DNSSEC validation. Truncated DNS answers
are not used any more. The flags and the output format are unchanged; some
domains can get a different DNSSEC status.

### Security

- DNS responses made for the purpose could keep a CPU busy for seconds, or for
  minutes, in the DNSSEC validation of one domain, also past `--timeout`. The
  owner of a probed domain can send them, and so can an attacker on the network
  path or in control of the resolver. No wrong status came from it. The changelog
  of [dnsdata-go 0.22.0](https://github.com/shigeya/dnsdata-go/blob/v0.22.0/CHANGELOG.md)
  describes the flaws and the limits. Affects v0.3.0 through v0.8.1, except with
  `--dnssec-mode ad-only`, which does not use the verifier.

### Fixed

- A DNS answer marked as truncated, which may lack records, was used as if
  it were complete. Over DoH (the default) the next provider is now asked,
  and the lookup is an error when every provider truncates. Before, a record
  missing from such an answer could be reported as absent, and the DNSSEC
  feature could be `misconfigured` or `unknown`; as the verifier's cache is
  shared, that could go on for the later domains of a batch run.
- The same with `--dns-server <ip>`, for an answer truncated over TCP as well
  as over UDP.

### Changed

- `github.com/shigeya/dnsdata-go` v0.21.0 → v0.22.0. What a report can show
  differently in validate mode:
  - a signed domain whose server makes its denial records anew for each query
    is `present` where it could be `unknown`, and one whose alias has another
    target in each answer is no longer `misconfigured` for that;
  - a domain below a top-level domain that does not exist is `present`, with
    the verdict `secure-nxdomain`, where it was `unknown`;
  - `misconfigured`, with the new `reason_code` `sig-check-limit`, for a domain
    whose validation takes more than 3,000 signature checks, and `no-matching-key`
    for one signed only by a DNSKEY without the Zone Key flag or with a protocol
    other than 3;
  - `misconfigured`, with `ds-mismatch`, for a domain whose keys match only the
    SHA-1 DS where its parent also has a SHA-256 one;
  - `unknown` or `misconfigured` for a domain whose zone, or the zone it is
    delegated from, uses more than 50 NSEC3 iterations, and for one whose server
    or forwarder leaves out NSEC or NSEC3 records of a proof.

## [0.8.1] — 2026-12-26

A security release: dnsdata-go moves from v0.19.0 to v0.21.0, which fixes
flaws in its DNSSEC validation. The flags and the output format are
unchanged; some domains can get a different DNSSEC status.

### Security

- Forged DNS responses could make the DNSSEC feature report `present` for a
  domain whose data or proofs are not authentic, or `absent` for a signed
  domain. An attacker needs to be on the network path or to control the
  resolver. The flaws are described in two advisories of dnsdata-go:
  [GHSA-vqf7-q9jr-wfpg](https://github.com/shigeya/dnsdata-go/security/advisories/GHSA-vqf7-q9jr-wfpg)
  (data signed with a key that is not the zone's) and
  [GHSA-5c39-w957-6m78](https://github.com/shigeya/dnsdata-go/security/advisories/GHSA-5c39-w957-6m78)
  (denial and wildcard proofs). Affects v0.3.0 through v0.8.0, except with
  `--dnssec-mode ad-only`, which does not use the verifier.
- The third advisory published with them,
  [GHSA-6wv8-78vc-m6m9](https://github.com/shigeya/dnsdata-go/security/advisories/GHSA-6wv8-78vc-m6m9)
  (records supplied as text), does not affect mailsec-probe: it uses only the
  network resolvers of dnsdata-go, and not the TTL of a validated answer.

### Added

- `SECURITY.md`: how to report a vulnerability.

### Changed

- `github.com/shigeya/dnsdata-go` v0.19.0 → v0.21.0. What a report can show
  differently in validate mode:
  - `unknown` or `misconfigured` instead of `absent`, for a domain below a
    zone whose server sends an incomplete NSEC3 Opt-Out proof;
  - `reason_code` `no-rrsig` where it was `no-matching-key`, for a Bogus
    answer that only another zone has signed;
  - a domain whose servers answer with upper-case letters in its name, which
    could be `misconfigured`, is validated.
- Documentation: the entry of 0.8.0 below says that the verdict with
  `--dnssec-cut-discovery signer` is the same as with `label`. That holds for
  the TXT queries mailsec-probe validates, but not for every query type of the
  verifier; the changelog of dnsdata-go 0.21.0 names the two that differ.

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
