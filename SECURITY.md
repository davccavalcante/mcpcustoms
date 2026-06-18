# Security Policy

`@takk/mcpcustoms` is a stable (1.0.0) library: a runtime customs and semantic
firewall that inspects Massive Intelligence (IM) agent tool calls before
execution. We take security reports seriously and aim to acknowledge each one
within two business days.

## Supported versions

Each published version follows strict SemVer (see [`SPEC.md`](./SPEC.md) §5 and
[`.github/RELEASING.md`](./.github/RELEASING.md)). Only the latest minor of the
current major receives security patches; an older major receives critical-CVE
fixes for 6 months after the next major lands.

| Package | Supported |
|---|---|
| `@takk/mcpcustoms` | current `latest` dist-tag |

## Reporting a vulnerability

**Please do not file public GitHub issues for security problems.** Send reports
to **davcavalcante@proton.me** (preferred) or **say@takk.ag** (Takk relay),
with the subject line beginning `[SECURITY]`.

Include, at minimum:

- Affected version (`npm ls @takk/mcpcustoms`).
- Reproduction steps or a minimal proof-of-concept (a tool call and the verdict
  it produced is ideal).
- Impact assessment (what an attacker can achieve).
- Any suggested mitigation.

If your report involves a vulnerability in a third-party peer dependency, please
also link the upstream advisory (CVE, GHSA, etc.) so we can coordinate the
disclosure.

PGP / signed reports are welcome but not required. If you need an out-of-band
channel, ask in the first message and we will propose one.

## Response process

1. Acknowledgement within **2 business days**.
2. Triage and severity assignment within **7 days**.
3. Fix targeted for the next release; critical issues ship as an out-of-band
   patch on the affected minor.
4. Coordinated disclosure: the reporter is credited in the changelog and
   advisory unless they request anonymity.

## Threat model in scope

Findings in any of the following are in scope:

- **Detector evasion.** A tool call that carries a real exploitation payload
  (command, SQL, or prompt injection, path traversal, secret exfiltration, or
  tool poisoning in metadata) yet receives an `allow` verdict under the default
  policy. Detectors run over a normalization pre-pass that undoes common
  obfuscation (base64, percent-encoding, Unicode NFKC, zero-width); a bypass
  that survives normalization, or a new obfuscation the pre-pass misses, is in
  scope. The detectors are conservative pattern matchers, not a full static
  analyzer, and MCPCustoms is defense-in-depth, not a sole control.
- **Capability-enforcement bypass.** Any way to make a call whose inferred side
  effects exceed the tool's declared side effects pass without a
  `side-effect-overreach` finding.
- **Publisher-verification bypass.** Any way to make `inspectManifest` accept a
  tool whose publisher signature is missing, forged, version-mismatched, or
  signed by a key outside the pinned trust set; or any trust-anchor confusion
  that admits an untrusted key.
- **Audit-trail tampering.** Any way to mutate a recorded audit event while
  `verifyAuditChain()` still returns `true`. Note the stated guarantee: the
  chain uses a NON-cryptographic FNV-1a digest, integrity bookkeeping against
  accidental corruption and naive edits, not cryptographic non-repudiation
  (see [`SPEC.md`](./SPEC.md)). A break of that stated guarantee is in scope; an
  adversary who recomputes the whole tail is a known, documented limitation.
- **State persistence.** Path traversal in the file state backend write path;
  any way to make MCPCustoms write outside the configured snapshot path.
- **Evidence and secret leakage.** Any path that copies more of a secret-bearing
  argument into a finding's `evidence`, the audit `detail`, or a telemetry event
  than the documented bound (evidence is truncated, and `redactEvidence`
  replaces it with a length-and-hash token).
- **Supply chain.** Tarball contamination, compromised npm scope, or a published
  artifact whose provenance attestation does not match the source commit.

## Out of scope

- The safety or correctness of the tool that runs AFTER an `allow` verdict.
  MCPCustoms inspects the call, it does not execute, sandbox, or vouch for the
  tool itself.
- Whether a `block` was "truly" malicious. The detectors are heuristic and
  tunable through the policy and custom detectors; false positives are
  configuration, not vulnerabilities.
- The custody of publisher private keys or of the pinned trust anchors before
  they reach MCPCustoms, that is the operator's key-management responsibility.
- Theoretical attacks against the cryptographic primitives themselves (Ed25519
  for publisher signatures), report those upstream.

## Supply-chain assurances

- **Zero required runtime dependencies.** The attack surface from transitive
  dependencies is eliminated. Sibling `@takk/*` packages are optional peers you
  install explicitly.
- **Provenance.** Every release is published with `npm publish --provenance`
  (SLSA attestation by GitHub Actions). Verify with
  `npm view @takk/mcpcustoms@<version> --json | jq .dist.attestations`.
- **Lockfile committed.** `pnpm-lock.yaml` is tracked in git for reproducible
  installs.
