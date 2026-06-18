/**
 * The MCPCustoms engine: a deterministic inspection pipeline that vets every tool call before
 * execution and reaches an allow, block, or ask verdict, with a hash-chained audit trail.
 *
 * Design invariants, all load-bearing:
 * - Deterministic and side-effect-free inspection: detectors are pure, the engine never executes
 *   the tool, never does network I/O, and (in `inspect`/`preview`) never reads the wall clock other
 *   than through the injected `clock`.
 * - Fail-closed: the default policy blocks critical and high findings and asks on medium, the
 *   opposite of allow-all.
 * - Append-only audit: every recorded inspection appends one frozen, hash-chained event.
 * - Non-fatal persistence and telemetry: a save fault or a listener throw never crashes the host.
 *
 * @packageDocumentation
 */

import { GENESIS_HASH, makeEvent, verifyAuditChain as verifyChain } from '../audit/chain.js';
import type { Signer } from '../crypto/signing.js';
import { DEFAULT_DETECTORS } from '../detectors/index.js';
import { CustomsError } from '../errors.js';
import { DEFAULT_POLICY, decide, dominantSeverity, riskScore } from '../policy/policy.js';
import { verifyPublisherClaim } from '../publisher/verify.js';
import { memoryState } from '../state/memory.js';
import { fnv1a64 } from '../stats/hash.js';
import type {
  AuditEvent,
  AuditKind,
  AuditOptions,
  Customs,
  CustomsOptions,
  CustomsStats,
  Decision,
  Finding,
  Policy,
  RegisteredDetector,
  StateSnapshot,
  TelemetryEvent,
  TelemetryListener,
  ToolCall,
  Verdict,
} from '../types.js';

/** Maps a decision to the audit kind that records it. */
const DECISION_KIND: Readonly<Record<Decision, AuditKind>> = {
  allow: 'inspect.allow',
  block: 'inspect.block',
  ask: 'inspect.ask',
};

/**
 * Creates an MCPCustoms inspection engine.
 *
 * With the default in-memory backend the engine is immediately usable and synchronous. With a
 * persistent backend, call {@link Customs.flush} once before the first inspection to restore the
 * prior audit trail.
 *
 * @param options - See {@link CustomsOptions}.
 * @returns A {@link Customs} engine.
 */
export function createCustoms(options: CustomsOptions = {}): Customs {
  const clock = options.clock ?? ((): number => Date.now());
  const backend = options.state ?? memoryState();
  const redact = options.redactEvidence ?? false;
  const maxAudit = options.maxAudit;
  // The signer is injected by the runtime entry: the Node entry ("@takk/mcpcustoms") defaults it to
  // nodeSigner, the web and edge entries to webSigner. The core stays free of any platform crypto
  // import; inspectManifest throws if it is reached without one.
  const signer: Signer | undefined = options.signer;
  const reputation = options.reputation;

  let policy: Policy = options.policy ?? DEFAULT_POLICY;
  const detectors = new Map<string, RegisteredDetector>();
  for (const detector of options.detectors ?? DEFAULT_DETECTORS) {
    detectors.set(detector.id, detector);
  }

  let audit: AuditEvent[] = [];
  let sequence = 0;
  let headHash = GENESIS_HASH;

  const listeners = new Set<TelemetryListener>();
  if (options.telemetry !== undefined) {
    listeners.add(options.telemetry);
  }

  let saveChain: Promise<void> = Promise.resolve();
  const restorePromise: Promise<void> = Promise.resolve(backend.load())
    .then((snapshot) => {
      if (snapshot !== undefined && audit.length === 0) {
        audit = snapshot.audit.map((event) => Object.freeze({ ...event }));
        sequence = snapshot.sequence;
        const last = audit[audit.length - 1];
        headHash = last !== undefined ? last.hash : GENESIS_HASH;
      }
    })
    .catch(() => {
      // A load fault must not crash the host; the engine degrades to an empty trail.
    });

  function emit(event: TelemetryEvent): void {
    for (const listener of listeners) {
      try {
        listener(event);
      } catch {
        // Telemetry is best-effort.
      }
    }
  }

  function buildSnapshot(): StateSnapshot {
    return Object.freeze({ version: 1, audit: [...audit], sequence }) as StateSnapshot;
  }

  function scheduleSave(): void {
    const snapshot = buildSnapshot();
    saveChain = saveChain
      .then(() => Promise.resolve(backend.save(snapshot)).then(() => undefined))
      .catch(() => {
        // Non-fatal: a transient save fault never crashes the host.
      });
  }

  /** Redacts a finding's evidence when redaction is on, leaving the rest intact. */
  function redactFinding(finding: Finding): Finding {
    if (!redact || finding.evidence === undefined) {
      return finding;
    }
    return {
      ...finding,
      evidence: `redacted:${finding.evidence.length}:${fnv1a64(finding.evidence)}`,
    };
  }

  function validateCall(call: ToolCall): void {
    if (typeof call.tool !== 'string' || call.tool.length === 0) {
      throw CustomsError.invalid('a tool call requires a non-empty tool name.');
    }
    if (typeof call.args !== 'object' || call.args === null || Array.isArray(call.args)) {
      throw CustomsError.invalid('a tool call requires an args object.');
    }
  }

  /** Runs every detector over the call, collecting and redacting findings. Detector throws are isolated. */
  function runDetectors(call: ToolCall): Finding[] {
    const findings: Finding[] = [];
    for (const detector of detectors.values()) {
      try {
        for (const finding of detector.detect(call)) {
          findings.push(redactFinding(finding));
        }
      } catch {
        // A misbehaving detector cannot break inspection; record an info finding and continue.
        findings.push({
          detector: detector.id,
          category: 'detector-error',
          severity: 'info',
          message: `detector '${detector.id}' threw during inspection`,
        });
      }
    }
    return findings;
  }

  /** Consults the optional reputation source, turning its verdict into zero or one finding. */
  function reputationFindings(call: ToolCall): Finding[] {
    if (reputation === undefined) {
      return [];
    }
    const verdict = reputation.lookup(call);
    if (verdict === undefined || verdict.status === 'unknown') {
      return [];
    }
    if (verdict.status === 'flagged') {
      return [
        {
          detector: 'reputation',
          category: 'reputation-flagged',
          severity: verdict.severity ?? 'high',
          message: verdict.reason ?? 'tool or publisher flagged by the reputation source',
        },
      ];
    }
    return [
      {
        detector: 'reputation',
        category: 'reputation-trusted',
        severity: 'info',
        message: verdict.reason ?? 'tool or publisher is on the trust list',
      },
    ];
  }

  /** All findings for a call: the detector suite plus the reputation signal. */
  function collectFindings(call: ToolCall): Finding[] {
    return [...runDetectors(call), ...reputationFindings(call)];
  }

  function buildVerdict(call: ToolCall, findings: Finding[], at: number): Verdict {
    const decision = decide(findings, policy);
    return {
      decision,
      riskScore: riskScore(findings),
      findings,
      tool: call.tool,
      at,
    };
  }

  function record(call: ToolCall, verdict: Verdict): Verdict {
    sequence += 1;
    const dominant = dominantSeverity(verdict.findings);
    const event = makeEvent(
      {
        sequence,
        at: verdict.at,
        kind: DECISION_KIND[verdict.decision],
        tool: call.tool,
        callId: call.callId ?? `call_${fnv1a64(`${call.tool}${sequence}${verdict.at}`)}`,
        decision: verdict.decision,
        riskScore: verdict.riskScore,
        detail: dominant !== undefined ? `${dominant}:${verdict.findings.length}` : 'clean',
      },
      headHash,
    );
    audit.push(event);
    headHash = event.hash;
    if (maxAudit !== undefined && audit.length > maxAudit) {
      audit = audit.slice(audit.length - maxAudit);
    }
    emit({
      kind: DECISION_KIND[verdict.decision],
      tool: call.tool,
      at: verdict.at,
      detail: {
        decision: verdict.decision,
        riskScore: verdict.riskScore,
        findings: verdict.findings.length,
      },
    });
    scheduleSave();
    return { ...verdict, sequence: event.sequence };
  }

  function preview(call: ToolCall): Verdict {
    validateCall(call);
    return buildVerdict(call, collectFindings(call), clock());
  }

  function inspect(call: ToolCall): Verdict {
    validateCall(call);
    const verdict = buildVerdict(call, collectFindings(call), clock());
    return record(call, verdict);
  }

  async function inspectManifest(
    call: ToolCall,
    trustedKeys: string | readonly string[],
  ): Promise<Verdict> {
    validateCall(call);
    if (signer === undefined) {
      throw CustomsError.invalid(
        'inspectManifest requires a signer: create the engine with createCustoms from "@takk/mcpcustoms" (Node) or "@takk/mcpcustoms/web" (browser and edge), or pass options.signer.',
      );
    }
    const findings = collectFindings(call);
    const publisherFinding = await verifyPublisherClaim(call, signer, trustedKeys);
    if (publisherFinding !== null) {
      findings.unshift(redactFinding(publisherFinding));
      emit({
        kind: 'publisher.rejected',
        tool: call.tool,
        at: clock(),
        detail: { category: publisherFinding.category },
      });
    } else {
      emit({ kind: 'publisher.verified', tool: call.tool, at: clock() });
    }
    const verdict = buildVerdict(call, findings, clock());
    return record(call, verdict);
  }

  function registerDetector(detector: RegisteredDetector): void {
    if (typeof detector.id !== 'string' || detector.id.length === 0) {
      throw CustomsError.invalid('a detector requires a non-empty id.');
    }
    if (typeof detector.detect !== 'function') {
      throw CustomsError.invalid('a detector requires a detect function.');
    }
    detectors.set(detector.id, detector);
  }

  function setPolicy(next: Policy): void {
    if (!Array.isArray(next.block) || !Array.isArray(next.ask)) {
      throw CustomsError.invalid('a policy requires block and ask severity arrays.');
    }
    policy = next;
  }

  function auditTrail(opts: AuditOptions = {}): readonly AuditEvent[] {
    let events: readonly AuditEvent[] = audit;
    if (opts.tool !== undefined) {
      events = events.filter((event) => event.tool === opts.tool);
    }
    if (opts.decision !== undefined) {
      events = events.filter((event) => event.decision === opts.decision);
    }
    if (opts.limit !== undefined && Number.isFinite(opts.limit) && opts.limit >= 0) {
      events = events.slice(Math.max(0, events.length - opts.limit));
    }
    return [...events];
  }

  function verifyAuditChain(): boolean {
    return verifyChain(audit);
  }

  function stats(): CustomsStats {
    const byDecision: Record<Decision, number> = { allow: 0, block: 0, ask: 0 };
    for (const event of audit) {
      byDecision[event.decision] += 1;
    }
    return {
      inspections: audit.length,
      byDecision,
      detectors: detectors.size,
      auditEvents: audit.length,
    };
  }

  function prune(beforeAt: number): number {
    const before = audit.length;
    audit = audit.filter((event) => event.at > beforeAt);
    const dropped = before - audit.length;
    if (dropped > 0) {
      // Re-seal the chain over the surviving events so verifyAuditChain stays meaningful after a
      // compaction; pruning is an explicit administrative action, not a tamper.
      let prev = GENESIS_HASH;
      audit = audit.map((event) => {
        const resealed = makeEvent(
          {
            sequence: event.sequence,
            at: event.at,
            kind: event.kind,
            tool: event.tool,
            callId: event.callId,
            decision: event.decision,
            riskScore: event.riskScore,
            detail: event.detail,
          },
          prev,
        );
        prev = resealed.hash;
        return resealed;
      });
      headHash = prev;
      emit({ kind: 'audit.pruned', at: clock(), detail: { count: dropped } });
      scheduleSave();
    }
    return dropped;
  }

  async function flush(): Promise<void> {
    await restorePromise;
    await saveChain;
    await backend.save(buildSnapshot());
  }

  function snapshot(): StateSnapshot {
    return buildSnapshot();
  }

  function on(listener: TelemetryListener): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  return {
    inspect,
    inspectManifest,
    preview,
    registerDetector,
    setPolicy,
    auditTrail,
    verifyAuditChain,
    stats,
    prune,
    flush,
    snapshot,
    on,
  };
}
