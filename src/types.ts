/**
 * Type surface of MCPCustoms, the runtime customs and semantic firewall for Massive
 * Intelligence (IM) agent tool calls.
 *
 * Everything here is data: the tool call being inspected (the merchandise), the findings each
 * detector raises, the verdict customs reaches, the policy that maps findings to a decision, the
 * append-only audit trail, the persistence contract, and the engine interface. No behavior lives
 * in this module; `core/createCustoms.ts`, `detectors/`, `policy/`, and the entry modules
 * implement it.
 *
 * @packageDocumentation
 */

import type { Signer } from './crypto/signing.js';

/**
 * Severity of a finding, ordered from most to least dangerous. The engine ranks a verdict by the
 * single highest-severity finding it collected.
 */
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/** Numeric rank of a severity, higher is more dangerous. Used to compute the dominant severity. */
export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

/**
 * A side effect a tool may perform. Tools (or the agent) declare the side effects they intend;
 * MCPCustoms blocks a call whose detected side effects exceed the declaration.
 */
export type SideEffect =
  | 'filesystem.read'
  | 'filesystem.write'
  | 'network'
  | 'process.exec'
  | 'env.read'
  | 'secrets.read'
  | 'database.write';

/** A cryptographic claim about who published a tool and at which version (version-locked). */
export interface PublisherClaim {
  /** Publisher identifier, for example an organization or author handle. */
  readonly id: string;
  /** Tool version the signature is bound to; swapping the version invalidates the signature. */
  readonly version: string;
  /** Publisher Ed25519 public key, base64url. The verifier checks this against a pinned trust set. */
  readonly publicKey: string;
  /** Detached Ed25519 signature, base64url, over the canonical manifest (tool, version, publisher). */
  readonly signature: string;
}

/**
 * The tool call presented to customs for inspection: the merchandise. Plain data, the host builds
 * it from whatever its framework calls a tool invocation.
 */
export interface ToolCall {
  /** Tool name, for example `shell.exec` or `fs.read`. Required, non-empty. */
  readonly tool: string;
  /** Optional MCP server id the tool belongs to. */
  readonly server?: string;
  /** The arguments the agent wants to pass. Inspected for exploitation patterns. */
  readonly args: Readonly<Record<string, unknown>>;
  /**
   * Optional tool description or metadata. Scanned for tool poisoning: hidden instructions
   * embedded in the tool's own metadata, the most prevalent MCP client-side attack.
   */
  readonly description?: string;
  /** Optional publisher claim, verified by `inspectManifest` against a pinned trust set. */
  readonly publisher?: PublisherClaim;
  /** Side effects the tool or agent declared. A call exceeding these is blocked. */
  readonly declaredSideEffects?: readonly SideEffect[];
  /** Optional caller-supplied id for correlation in the audit trail. */
  readonly callId?: string;
}

/** One issue raised by a detector during inspection. */
export interface Finding {
  /** Detector id, for example `parameter.command-injection`. */
  readonly detector: string;
  /** Finding category, for example `command-injection`, `path-traversal`, `tool-poisoning`. */
  readonly category: string;
  /** How dangerous the finding is. */
  readonly severity: Severity;
  /** Human-readable description of what was found. */
  readonly message: string;
  /** The argument path where the issue was found, for example `args.command`. */
  readonly path?: string;
  /** The offending evidence, truncated and optionally redacted. */
  readonly evidence?: string;
}

/** The decision customs reaches for a tool call. */
export type Decision = 'allow' | 'block' | 'ask';

/** The verdict customs returns for an inspected tool call. */
export interface Verdict {
  /** Allow the call, block it, or escalate to a human. */
  readonly decision: Decision;
  /** A 0 to 100 risk score derived from the findings, monotonic in severity and count. */
  readonly riskScore: number;
  /** Every finding collected, in detector order. */
  readonly findings: readonly Finding[];
  /** The tool the verdict concerns. */
  readonly tool: string;
  /** Transaction instant (epoch ms) at which the verdict was reached. */
  readonly at: number;
  /** Audit sequence number when the verdict was recorded, omitted for a pure check. */
  readonly sequence?: number;
}

/** A detector: a pure function from a tool call to zero or more findings. No I/O, no clock. */
export type Detector = (call: ToolCall) => readonly Finding[];

/** A detector registered with the engine under a stable id. */
export interface RegisteredDetector {
  /** Stable detector id. */
  readonly id: string;
  /** The detection function. */
  readonly detect: Detector;
}

/**
 * The policy mapping the dominant finding severity to a decision. A severity in `block` blocks the
 * call; a severity in `ask` (and not in `block`) escalates to a human; anything lower allows.
 */
export interface Policy {
  /** Severities that block the call. */
  readonly block: readonly Severity[];
  /** Severities that escalate to ask-a-human (when not already blocking). */
  readonly ask: readonly Severity[];
}

/** The kinds of operation recorded in the audit trail. The space is minor-extensible. */
export type AuditKind =
  | 'inspect.allow'
  | 'inspect.block'
  | 'inspect.ask'
  | 'publisher.verified'
  | 'publisher.rejected';

/**
 * One immutable, hash-chained entry in the audit trail. Each event is frozen on creation and on
 * load; `hash` folds the previous event's `hash` with this event's content, so a retroactive edit
 * breaks every subsequent hash. Integrity bookkeeping, not cryptographic non-repudiation.
 */
export interface AuditEvent {
  /** Monotonic sequence number, starting at 1. */
  readonly sequence: number;
  /** Transaction instant (epoch ms). */
  readonly at: number;
  /** What happened. */
  readonly kind: AuditKind;
  /** The tool the event concerns. */
  readonly tool: string;
  /** The caller-supplied call id, or a generated one. */
  readonly callId: string;
  /** The decision reached. */
  readonly decision: Decision;
  /** The risk score at decision time. */
  readonly riskScore: number;
  /** Human-readable detail, for example the dominant finding category. */
  readonly detail: string;
  /** `hash` of the preceding event, or the genesis sentinel for the first event. */
  readonly prevHash: string;
  /** Digest of this event chained onto `prevHash`. */
  readonly hash: string;
}

/** Options of {@link Customs.auditTrail}. */
export interface AuditOptions {
  /** Return only the most recent `limit` events, in chronological order. */
  readonly limit?: number;
  /** Restrict to events about a single tool. */
  readonly tool?: string;
  /** Restrict to events of a single decision. */
  readonly decision?: Decision;
}

/** Aggregate counts over the audit trail, from {@link Customs.stats}. */
export interface CustomsStats {
  /** Total inspections recorded. */
  readonly inspections: number;
  /** Count per decision. */
  readonly byDecision: Readonly<Record<Decision, number>>;
  /** Number of registered detectors. */
  readonly detectors: number;
  /** Number of audit events. */
  readonly auditEvents: number;
}

/** A telemetry event emitted to listeners. Best-effort, never awaited. */
export interface TelemetryEvent {
  /** Event kind. */
  readonly kind: AuditKind | 'detector.error' | 'audit.pruned';
  /** The tool the event concerns, when applicable. */
  readonly tool?: string;
  /** Transaction instant (epoch ms). */
  readonly at: number;
  /** Optional structured detail. */
  readonly detail?: Readonly<Record<string, string | number | boolean>>;
}

/** A telemetry listener. Exceptions thrown by a listener are swallowed and never reach a caller. */
export type TelemetryListener = (event: TelemetryEvent) => void;

/** Serialized engine state: the audit trail plus its sequence counter. JSON-round-trippable. */
export interface StateSnapshot {
  /** Snapshot layout version. The only supported value in 1.0 is the literal 1. */
  readonly version: 1;
  /** The full audit trail, in sequence order. */
  readonly audit: readonly AuditEvent[];
  /** The audit sequence counter, so restored engines continue the chain. */
  readonly sequence: number;
}

/** Persistence contract. Two async methods over one snapshot. */
export interface StateBackend {
  /** Resolves to the last saved snapshot, or `undefined` before the first save. */
  load(): Promise<StateSnapshot | undefined>;
  /** Persists `snapshot`. */
  save(snapshot: StateSnapshot): Promise<void>;
}

/** Minimal structural key-value client, satisfied by Redis, Upstash, Cloudflare KV in one line. */
export interface KvLike {
  /** Returns the string at `key`, or `null`/`undefined` when absent. */
  get(key: string): Promise<string | null | undefined> | string | null | undefined;
  /** Stores `value` at `key`. */
  set(key: string, value: string): Promise<unknown> | unknown;
}

/** Status a {@link ReputationSource} returns for a tool or its publisher. */
export type ReputationStatus = 'trusted' | 'flagged' | 'unknown';

/** A reputation source's verdict about a tool call's tool or publisher. */
export interface ReputationVerdict {
  /** Whether the tool or publisher is trusted, flagged, or unknown to the source. */
  readonly status: ReputationStatus;
  /** Human-readable reason, surfaced on the resulting finding. */
  readonly reason?: string;
  /** Severity for a `flagged` status; defaults to `high`. Ignored for other statuses. */
  readonly severity?: Severity;
}

/**
 * A pluggable reputation or allow/deny signal consulted on every inspection. The lookup is
 * synchronous so inspection stays synchronous: back it with an in-memory map preloaded out of band
 * (an allowlist, a denylist, or a snapshot of a reputation database). A `flagged` status
 * contributes a blocking-eligible finding; a `trusted` status contributes an informational
 * provenance finding; `unknown` (or `undefined`) is a no-op. This is the on-ramp for an external
 * reputation database without coupling the core to any service.
 */
export interface ReputationSource {
  /** Returns a verdict for the call's tool or publisher, or `undefined` to abstain. */
  lookup(call: ToolCall): ReputationVerdict | undefined;
}

/** Options of {@link createCustoms}. */
export interface CustomsOptions {
  /** Clock returning the current instant in epoch ms. Defaults to `() => Date.now()`. */
  readonly clock?: () => number;
  /** Persistence backend for the audit trail. Defaults to in-memory (non-durable). */
  readonly state?: StateBackend;
  /** The decision policy. Defaults to {@link import('./policy/policy.js').DEFAULT_POLICY}. */
  readonly policy?: Policy;
  /**
   * The detectors to run. Defaults to the built-in suite (path traversal, command, SQL and prompt
   * injection, secret exfiltration, tool poisoning, side-effect overreach). Pass an empty array to
   * start with none and register your own.
   */
  readonly detectors?: readonly RegisteredDetector[];
  /** When true, evidence strings in findings are redacted to a length and a hash. Defaults to false. */
  readonly redactEvidence?: boolean;
  /** Hard cap on retained audit events. Oldest are dropped past it. Unbounded by default. */
  readonly maxAudit?: number;
  /** Optional telemetry listener. */
  readonly telemetry?: TelemetryListener;
  /**
   * The Ed25519 signer {@link Customs.inspectManifest} uses to verify publisher claims. Defaults
   * to the Node signer ({@link import('./crypto/signing.js').nodeSigner}). Pass `webSigner()` in
   * browser and edge runtimes, or a custom signer backed by an HSM or KMS.
   */
  readonly signer?: Signer;
  /**
   * Optional reputation or allow/deny signal consulted on every inspection. A `flagged` result
   * contributes a finding (default `high`); a `trusted` result contributes an `info` finding. Use
   * {@link import('./reputation/reputation.js').staticReputation} for an in-memory map, or supply
   * your own source backed by a reputation database snapshot.
   */
  readonly reputation?: ReputationSource;
}

/**
 * The MCPCustoms engine: inspect every tool call before execution, reach an allow, block, or ask
 * verdict, and keep a tamper-evident record of every decision.
 */
export interface Customs {
  /**
   * Inspects a tool call with the registered detectors and the policy, records the verdict in the
   * audit trail, and returns it. Pure-static and synchronous: it never executes the tool and never
   * does I/O. Publisher signatures, if present, are not cryptographically verified here; use
   * {@link Customs.inspectManifest} for that.
   */
  inspect(call: ToolCall): Verdict;
  /**
   * Like {@link Customs.inspect}, plus cryptographic verification of the tool's publisher claim
   * against a pinned trust set. A call whose publisher signature is missing, untrusted, or invalid
   * gains a critical finding and is blocked under the default policy. Async because verification
   * uses the Ed25519 signer.
   */
  inspectManifest(call: ToolCall, trustedKeys: string | readonly string[]): Promise<Verdict>;
  /** Checks a call WITHOUT recording it in the audit trail. For dry runs and previews. */
  preview(call: ToolCall): Verdict;
  /** Registers an additional detector. Re-registering an id replaces it. */
  registerDetector(detector: RegisteredDetector): void;
  /** Replaces the active policy. */
  setPolicy(policy: Policy): void;
  /** Returns audit events matching `options`, in chronological order. */
  auditTrail(options?: AuditOptions): readonly AuditEvent[];
  /** Recomputes the audit hash chain and returns true when it is intact. */
  verifyAuditChain(): boolean;
  /** Returns aggregate statistics. */
  stats(): CustomsStats;
  /** Drops audit events recorded at or before `beforeAt`, bounding the trail. Returns the count dropped. */
  prune(beforeAt: number): number;
  /** Persists the current snapshot, awaiting any pending restore first. */
  flush(): Promise<void>;
  /** Returns a frozen snapshot of the current state. */
  snapshot(): StateSnapshot;
  /** Registers a telemetry listener and returns an unsubscribe function. */
  on(listener: TelemetryListener): () => void;
}
