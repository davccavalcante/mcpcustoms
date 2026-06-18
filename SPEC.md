# @takk/mcpcustoms, Technical Specification

**Version:** 1.0.0
**Status:** Stable
**License:** Apache-2.0

This document is the binding contract between `@takk/mcpcustoms` and its consumers. Behavior described here is covered by SemVer: breaking changes require a major version bump and a deprecation cycle (see [SEMVER POLICY](#52-semver-policy)).

---

## 1. Purpose

MCPCustoms is a universal, zero-runtime-dependency library and CLI that sits between a Massive Intelligence (IM) agent and the tools it invokes, and inspects each tool call **before it executes**:

- **Intercepting** the call as data (tool name, arguments, metadata, declared capabilities, optional publisher claim).
- **Detecting** parameter exploitation (path traversal, command, SQL, and prompt injection, secret exfiltration) and tool poisoning hidden in tool metadata.
- **Enforcing** that the call's inferred side effects do not exceed what the tool declared.
- **Verifying** an optional Ed25519 signed publisher against a pinned trust anchor.
- **Deciding** allow, block, or ask via a fail-closed policy, and recording the decision in a hash-chained audit trail.

It is library-shaped, not service-shaped. Inspection is deterministic and side-effect-free: it never executes the tool, performs no network I/O, and reads time only through an injectable clock. It is compatible with any MCP server and any agent framework.

---

## 2. Public surface

### 2.1 Entry points

The package ships eight subpath exports, each with separate `import` (ESM) and `require` (CJS) conditions and matching `.d.ts` / `.d.cts` files:

| Subpath | Use |
|---|---|
| `.` | Core: `createCustoms`, detectors, policy, signers, state backends, errors, types (Node) |
| `./publisher` | Sign and verify version-locked publisher manifests |
| `./integrations` | Framework-agnostic guard, `createGuard`, `guardTool`, `enforceVerdict` |
| `./vercel` | Guard Vercel AI SDK tools (`guardVercelTool`, `guardVercelTools`) |
| `./mcp` | Guard Model Context Protocol `tools/call` (`guardMcpCall`, `inspectMcpCall`) |
| `./store` | Audit state backends: `memoryState`, `fileState`, `kvState` |
| `./web` | Browser entry: `createCustoms` bound to the Web Crypto signer, no Node built-ins |
| `./edge` | Edge-runtime entry: Web Crypto signer plus `kvState` |
| `./package.json` | Manifest access for tooling |

An `mcpcustoms` binary is exposed via `package.json#bin -> ./dist/cli/index.js`.

### 2.2 Core API

#### `createCustoms(options?: CustomsOptions): Customs`

Creates an inspection engine. The Node entry binds the Node Ed25519 signer; the `web` and `edge` entries bind the Web Crypto signer. With the default in-memory backend the engine is synchronous and immediately usable.

```ts
interface CustomsOptions {
  clock?: () => number;          // epoch ms, defaults to Date.now
  state?: StateBackend;          // audit persistence, defaults to in-memory
  policy?: Policy;               // defaults to DEFAULT_POLICY (fail-closed)
  detectors?: readonly RegisteredDetector[]; // defaults to DEFAULT_DETECTORS
  redactEvidence?: boolean;      // replace finding evidence with a length+hash token
  maxAudit?: number;             // hard cap on retained audit events
  telemetry?: TelemetryListener; // best-effort, never awaited
  signer?: Signer;               // Ed25519 signer for inspectManifest
  reputation?: ReputationSource; // synchronous allow/deny or reputation signal
}
```

#### `Customs`

```ts
interface Customs {
  inspect(call: ToolCall): Verdict;                                   // static, synchronous, records
  inspectManifest(call: ToolCall, trustedKeys: string | readonly string[]): Promise<Verdict>;
  preview(call: ToolCall): Verdict;                                   // inspect WITHOUT recording
  registerDetector(detector: RegisteredDetector): void;
  setPolicy(policy: Policy): void;
  auditTrail(options?: AuditOptions): readonly AuditEvent[];
  verifyAuditChain(): boolean;
  stats(): CustomsStats;
  prune(beforeAt: number): number;
  flush(): Promise<void>;        // restore-then-persist the snapshot
  snapshot(): StateSnapshot;
  on(listener: TelemetryListener): () => void; // returns an unsubscribe
}
```

#### Domain types

```ts
type Decision = 'allow' | 'block' | 'ask';
type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
type SideEffect = 'filesystem.read' | 'filesystem.write' | 'network'
                | 'process.exec' | 'env.read' | 'secrets.read' | 'database.write';

interface ToolCall {
  tool: string;                                  // required, non-empty
  server?: string;
  args: Readonly<Record<string, unknown>>;       // required object
  description?: string;                           // scanned for tool poisoning
  publisher?: PublisherClaim;                     // verified by inspectManifest
  declaredSideEffects?: readonly SideEffect[];
  callId?: string;
}

interface Finding {
  detector: string; category: string; severity: Severity;
  message: string; path?: string; evidence?: string;
}

interface Verdict {
  decision: Decision; riskScore: number;         // 0..100
  findings: readonly Finding[]; tool: string; at: number; sequence?: number;
}

type Detector = (call: ToolCall) => readonly Finding[]; // pure, no I/O, no clock
interface Policy { block: readonly Severity[]; ask: readonly Severity[]; }
interface PublisherClaim { id: string; version: string; publicKey: string; signature: string; }
```

### 2.3 Error model

A single error class is thrown, branchable on a stable `code`:

```
Error
 └─ CustomsError  (name === 'CustomsError', cross-realm safe)
```

| Code | Raised when |
|---|---|
| `ERR_INVALID_INPUT` | A caller-contract violation (empty tool name, non-object args, malformed policy, invalid detector, missing signer for `inspectManifest`) |
| `ERR_BLOCKED` | A guard wrapper refused a blocked or unapproved call; the offending `verdict` is attached |
| `ERR_NOT_FOUND` | A requested entity does not exist |
| `ERR_LIMIT_REACHED` | A configured limit was hit |
| `ERR_STATE_LOAD` / `ERR_STATE_VERSION` | A persisted snapshot is unparseable or of an unsupported version |

A blocked tool call is NOT an error: it is a `Verdict` with `decision: 'block'`. The code space is open; new codes may appear in minors.

### 2.4 Telemetry events

```ts
interface TelemetryEvent {
  kind: 'inspect.allow' | 'inspect.block' | 'inspect.ask'
      | 'publisher.verified' | 'publisher.rejected'
      | 'detector.error' | 'audit.pruned';
  tool?: string; at: number; detail?: Record<string, string | number | boolean>;
}
```

A listener that throws is caught and ignored; misbehaving subscribers cannot crash the engine.

---

## 3. Architecture

```
+-----------------------------------------+
| Agent / framework                       |
| const v = customs.inspect(toolCall)     |
+-------------------+---------------------+
                    | tool call as data
                    v
+-----------------------------------------+
| Customs engine (deterministic)          |
| 1. validate the call                    |
| 2. run detectors  -> Finding[]          |
| 3. (inspectManifest) verify publisher   |
| 4. policy.decide  -> allow/block/ask    |
| 5. record hash-chained audit event      |
+-------------------+---------------------+
                    | Verdict
                    v
        Caller / guard decides to run, block, or ask
```

### 3.1 Detectors (default suite)

Pure functions over the call. The default suite, in run order: `metadata.tool-poisoning` (critical), `parameter.command-injection` (critical), `parameter.path-traversal` (high), `parameter.sql-injection` (high), `parameter.secret-exfiltration` (high), `parameter.prompt-injection` (medium), `capability.side-effect-overreach` (high). A detector that throws is isolated and yields one `info` finding rather than breaking inspection. Evidence is truncated to 120 characters.

Before matching, each string argument and the description pass through a bounded, pure normalization pre-pass (`normalizeVariants`): percent-decoding, embedded-base64 decoding of mostly-printable runs, Unicode NFKC folding, and zero-width stripping, depth-bounded and count-bounded. A pattern that matches a decoded view raises a finding marked `(after decoding)`. This is defense-in-depth against common obfuscation, not a guarantee that every encoding is undone; the detectors remain heuristic.

When `options.reputation` is set, every inspection also consults the synchronous `ReputationSource.lookup(call)`: a `flagged` result contributes a finding (default `high`), a `trusted` result an `info` finding, `unknown` or `undefined` a no-op. The core ships no reputation database; `staticReputation` builds a source from in-memory allow and deny sets, and a host can back a richer source with a database snapshot.

### 3.2 Policy and risk score

`dominantSeverity` is the single highest-severity finding. `decide(findings, policy)` blocks when the dominant rank is at least the least-severe `block` severity, else asks when at least the least-severe `ask` severity, else allows. `riskScore` is a severity-keyed base (critical 90, high 70, medium 40, low 15, info 5) plus a bounded bump for additional findings, capped at 100; no findings score 0. `DEFAULT_POLICY` blocks `critical`/`high`, asks `medium`. `STRICT_POLICY` blocks down to `medium`, asks `low`.

### 3.3 Publisher verification

The signed manifest is the newline-joined `[tool, publisherId, version]`, so a signature is version-locked. `inspectManifest` verifies the claim against the pinned `trustedKeys`: a missing claim yields a `high` `unsigned-publisher` finding; an untrusted key or an invalid signature yields a `critical` finding. Ed25519 keys are the raw 32-byte key and seed, base64url, byte-identical across `nodeSigner` (`node:crypto`) and `webSigner` (Web Crypto).

### 3.4 Audit trail

Each recorded inspection appends one frozen `AuditEvent { sequence, at, kind, tool, callId, decision, riskScore, detail, prevHash, hash }`. The `hash` folds the previous event's hash with the current event's fields using FNV-1a (the genesis sentinel is sixteen zeros). `verifyAuditChain` walks and recomputes the chain. This is integrity bookkeeping against accidental corruption and naive edits, NOT cryptographic non-repudiation. `maxAudit` bounds retention; `prune(beforeAt)` drops older events and re-seals the surviving chain.

### 3.5 State backends

- `memoryState`: in-process, default, ephemeral.
- `fileState({ path })`: one JSON snapshot, atomic tmp-then-rename writes, corrupt-file quarantine. Node only (`node:fs` loaded lazily).
- `kvState(kv, key?)`: one JSON string under one key in any structural `KvLike` store (Redis, Upstash, Cloudflare KV).

Persistence is non-fatal: a load or save fault never crashes the host. `flush()` awaits the pending restore, then persists.

---

## 4. Operational characteristics

The library is small; targets here are runtime characteristics, not service SLOs.

| Target | Budget |
|---|---|
| Runtime dependencies (required) | 0 |
| ESM core bundle (`dist/index.js`) | <= 14 KB brotli |
| CJS core bundle (`dist/index.cjs`) | <= 14 KB brotli |
| `web` / `edge` bundles | <= 14 KB brotli, zero `node:` references |
| Per-call inspection overhead | sub-millisecond on M-series Mac |
| Engines | Node >= 20.0.0 |

Bundle budgets are enforced by `size-limit` in CI. Inspection performs no I/O and no allocation beyond the findings it returns.

---

## 5. Stability promise

### 5.1 What counts as the public API

For 1.0.0 onward:

- Every name exported from `./dist/index.{js,cjs,d.ts}` and from each subpath export.
- Every type, interface, class shape, function signature, and discriminated-union variant reachable from those exports.
- The shape of `CustomsOptions`, `ToolCall`, `Verdict`, `Finding`, `Policy`, `AuditEvent`, `StateSnapshot`, `PublisherClaim`, and every telemetry event payload.
- The CLI flags and subcommands of `mcpcustoms`.
- The on-disk JSON snapshot schema (`version: 1`).

Not part of the public API: anything inside `src/` not re-exported from an entry point; the format of debug log lines; the internal layout of the engine's intermediate state.

### 5.2 SemVer policy

| Change | Bump |
|---|---|
| Bug fix, internal refactor, doc-only | patch (`1.0.0 -> 1.0.1`) |
| New export, new optional field, new event kind, new detector | minor (`1.0.0 -> 1.1.0`) |
| Renaming/removing an export, signature change, on-disk schema change, CLI flag removal | major (`1.0.0 -> 2.0.0`) |

A new detector or a tightened default pattern can change a verdict; such changes ship as a minor with a CHANGELOG note, never silently in a patch.

### 5.3 Deprecation policy

1. **Announce** in a minor of the current major: `@deprecated` JSDoc plus a debounced runtime `console.warn`.
2. **Ship** the deprecated API for at least one further minor; consumers always have a non-deprecated path.
3. **Remove** only in the next major, with a `MIGRATING.md` recipe.

Security-driven exceptions ship in the next patch across all supported majors with a `### Security` CHANGELOG entry.

### 5.4 License and provenance invariants

- License stays Apache-2.0 within a major.
- `NOTICE` is preserved verbatim in the tarball.
- Every release is published with `--provenance` (SLSA attestation by GitHub Actions). Verify via `npm view @takk/mcpcustoms@<version> --json | jq .dist.attestations`.

---

## 6. Runtime expectations

- MCPCustoms is a library; it does not call out to any service at import time.
- Inspection (`inspect`, `preview`) is synchronous, deterministic, and side-effect-free. `inspectManifest` is async only because Ed25519 verification is.
- With a persistent backend, call `flush()` once before the first inspection to restore the prior trail; the engine degrades to an empty trail if a load faults.
- Persistence is fire-and-forget by design; persistence errors are non-fatal and never propagate to the caller. In-memory state remains authoritative for the lifetime of the engine.
- All telemetry listeners are invoked synchronously; throwing in a listener is caught and ignored.

---

## 7. Test surface

- Unit tests for every detector, the policy and risk score, the audit chain, the publisher verification, the state backends, the engine, the framework adapters, and the CLI.
- The CLI is exercised in-process via `runCli` over an injected `CliIO`; the distribution smoke (`scripts/smoke-dist.mjs`) spawns the built binary with `node` directly.
- Cross-runtime crypto interop: a Node signature verifies under Web Crypto and vice versa.

Coverage thresholds enforced via `vitest.config.ts`: `lines >= 80`, `functions >= 80`, `branches >= 60`, `statements >= 80`. Current run (1.0.0): `lines 95.7%, statements 95.3%, functions 98.6%, branches 89.1%`, 158 tests across 19 suites on Node 20, 22, and 24.

---

## 8. Non-goals (in 1.0)

- Executing, sandboxing, or proxying the tool itself; MCPCustoms inspects and decides, the host runs.
- A complete static analyzer or a formal taint engine; the detectors are conservative, tunable pattern matchers.
- Distributed or transactional audit storage beyond the structural `kvState` contract.
- A hosted dashboard (a separate product, if any).

See [TASK.md](./TASK.md) for the live deferred-work list.
