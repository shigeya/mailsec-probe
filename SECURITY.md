# Security Policy

## Supported versions

Security fixes are made in the latest release only.

## Reporting a vulnerability

Please do not open a public issue or pull request for a security problem.

Report it privately on GitHub: open the
[Security advisories page](https://github.com/shigeya/mailsec-probe/security/advisories)
of this repository and choose **Report a vulnerability**.

DNSSEC validation comes from
[dnsdata-go](https://github.com/shigeya/dnsdata-go). If the problem is in a
DNSSEC verdict, please report it there.

A report is easiest to act on with:

- the version or commit, and the command line;
- the domain, or the DNS, HTTPS or SMTP responses involved, or a test that
  shows the problem;
- the output you got and the one you expected.

## What to expect

We aim to answer within 7 days. When a report is confirmed, we prepare the fix
in private, release it, and publish a GitHub security advisory that credits you
unless you prefer otherwise.

## Scope

In scope: output that reports a protection as present when it is not, and
input from DNS, HTTPS or SMTP that crashes the tool or makes it act outside
its documented behaviour.
