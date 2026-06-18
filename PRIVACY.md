# Privacy Notice for MCPCustoms

This notice describes what data `@takk/mcpcustoms` processes when you install
and run it. MCPCustoms is an npm library and CLI that runs entirely inside your
own process and infrastructure. The author (David C Cavalcante) hosts no
service, sees no traffic, and collects no telemetry.

Last updated: **2026-06-18**.

---

## 1. What MCPCustoms is, and isn't

MCPCustoms is a library you install and run in your own environment. There is
**no MCPCustoms cloud**, no account, no sign-up. The author does not host any
endpoint that your installation talks to. MCPCustoms inspects the tool calls you
hand it and returns a verdict; it never executes a tool and makes **no network
calls of its own**.

---

## 2. Data MCPCustoms processes (in your process)

### 2.1 Tool calls (in memory, transient)

You pass each tool call to `inspect`, `preview`, or `inspectManifest`. MCPCustoms
reads the tool name, the arguments, the optional description and publisher claim,
and any declared side effects, runs the detectors over them in process memory,
and returns a verdict. The call is inspected, never executed, and never sent
anywhere.

### 2.2 Audit trail (in memory by default)

Each recorded inspection appends one audit event: a sequence number, a
timestamp, the decision, the risk score, the tool name, the call id, a short
detail (the dominant finding severity and count), and the chain hashes. The
event records the **decision about** a call, not the call's arguments. With the
default `memory` backend this trail lives only in process memory and is
discarded on exit.

### 2.3 Finding evidence, and redaction

When a detector matches, the finding may carry a short `evidence` string: the
matched substring, truncated to at most 120 characters. Because that substring
comes from the argument you submitted, it can contain a fragment of your data.
Two controls bound this: evidence is always truncated, and constructing the
engine with `redactEvidence: true` replaces it with a non-reversible
`redacted:<length>:<hash>` token, so no raw fragment is retained in the findings
or in the audit detail.

### 2.4 Persisted audit trail (only if you choose the `file` or `kv` backend)

If you pass `state: fileState(...)` or `state: kvState(...)`, MCPCustoms
serializes the audit-trail snapshot (the array of audit events plus the sequence
counter) to the location you specify. The snapshot contains the event metadata
described above, plus any redacted or truncated evidence a finding carried. It
never contains executed-tool output, because MCPCustoms never executes the tool.
The snapshot is therefore operational metadata, not a credential store. Treat it
according to your own threat model; a typical project simply adds the file to
`.gitignore`.

---

## 3. Data MCPCustoms does NOT collect

- **No telemetry to the author.** MCPCustoms makes zero outbound network calls.
  The telemetry surface is an in-process event listener you subscribe to
  yourself; nothing leaves your process unless you wire it to leave.
- **No analytics.** No usage statistics, no error reporting, no fingerprinting.
- **No third-party SDK that phones home.** MCPCustoms has zero required runtime
  dependencies. The optional sibling `@takk/*` peers are first-party and resolved
  only when their bridge is used; audit your tree with `npm ls --all`.

---

## 4. GDPR + LGPD posture

MCPCustoms processes the tool-call data you feed it for the sole purpose of
inspecting it, and persists only audit-event metadata (and bounded, redactable
evidence) when you enable a durable backend. The prompts, arguments, and payloads
you inspect are **your** data under **your** control.

For operators in scope of **GDPR** or **LGPD**:

- **Minimisation**: the audit trail stores event metadata, not arguments. Enable
  `redactEvidence` to keep raw argument fragments out of findings entirely, and
  set `maxAudit` to bound retention.
- **Right to erasure**: delete the persisted snapshot, or call `prune(beforeAt)`
  to drop events up to a cutoff, to remove persisted MCPCustoms state.
- **Portability**: the snapshot is a plain JSON document and portable by
  construction.

---

## 5. Security disclosure

See [`SECURITY.md`](./SECURITY.md) for vulnerability reports and the threat
model. The author can be reached at **davcavalcante@proton.me** (preferred) or
**say@takk.ag** (Takk relay) with the `[SECURITY]` prefix.

---

## 6. Children

MCPCustoms is developer infrastructure with no user-facing surface and no
features directed at children. It is not intended for direct use by children
under 13.

---

## 7. Changes to this notice

This file is versioned in git alongside the code. Material changes are announced
in [`CHANGELOG.md`](./CHANGELOG.md) and in the next release notes on GitHub.

---

## 8. Contact

- General (author): **davcavalcante@proton.me**
- Takk relay: **say@takk.ag**
- LinkedIn: <https://linkedin.com/in/hellodav>
- Security: **davcavalcante@proton.me** (or **say@takk.ag**) with the
  `[SECURITY]` prefix (see [`SECURITY.md`](./SECURITY.md)).
