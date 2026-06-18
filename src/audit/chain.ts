/**
 * Hash-chained audit trail primitives for MCPCustoms.
 *
 * Every inspection appends one {@link AuditEvent}. Each event's `hash` folds the previous event's
 * `hash` together with this event's own fields, so the chain is tamper-evident: altering any
 * earlier event changes its `hash`, which breaks the `prevHash` link of the next event, and so on
 * to the head. {@link verifyAuditChain} walks the chain and reports whether it is intact.
 *
 * This is integrity bookkeeping with a non-cryptographic digest (FNV-1a), strong enough to catch
 * accidental corruption and naive edits, not strong enough to resist a determined adversary who
 * can recompute the whole tail. A host that needs cryptographic non-repudiation signs the snapshot
 * out of band. The events are also frozen with `Object.freeze` on creation and on load, so a caller
 * holding a reference cannot mutate history in place.
 *
 * @packageDocumentation
 */

import { combineKeys } from '../stats/hash.js';
import type { AuditEvent, AuditKind, Decision } from '../types.js';

/** The prevHash of the first event: a fixed 16-zero sentinel, never a real digest. */
export const GENESIS_HASH = '0000000000000000';

/** The fields that define one event's content, before its own hash is folded in. */
export interface AuditEventInput {
  /** Monotonic sequence number, starting at 1. */
  readonly sequence: number;
  /** Transaction instant (epoch ms). */
  readonly at: number;
  /** What happened. */
  readonly kind: AuditKind;
  /** The tool the event concerns. */
  readonly tool: string;
  /** The call id. */
  readonly callId: string;
  /** The decision reached. */
  readonly decision: Decision;
  /** The risk score at decision time. */
  readonly riskScore: number;
  /** Human-readable detail. */
  readonly detail: string;
}

/**
 * Computes the digest of one event chained onto `prevHash`. Pure and deterministic: the same
 * inputs always yield the same digest, across runs and runtimes.
 *
 * @param input - The event content.
 * @param prevHash - The preceding event's hash, or {@link GENESIS_HASH} for the first event.
 * @returns A 16-character lowercase hex digest.
 */
export function hashEvent(input: AuditEventInput, prevHash: string): string {
  return combineKeys([
    prevHash,
    String(input.sequence),
    String(input.at),
    input.kind,
    input.tool,
    input.callId,
    input.decision,
    String(input.riskScore),
    input.detail,
  ]);
}

/**
 * Builds the next frozen audit event from its content and the current chain head.
 *
 * @param input - The event content.
 * @param prevHash - The current head hash, or {@link GENESIS_HASH} when the trail is empty.
 * @returns A frozen {@link AuditEvent}.
 */
export function makeEvent(input: AuditEventInput, prevHash: string): AuditEvent {
  const hash = hashEvent(input, prevHash);
  return Object.freeze({
    sequence: input.sequence,
    at: input.at,
    kind: input.kind,
    tool: input.tool,
    callId: input.callId,
    decision: input.decision,
    riskScore: input.riskScore,
    detail: input.detail,
    prevHash,
    hash,
  });
}

/**
 * Walks an audit trail and verifies the hash chain: each event's `prevHash` must equal the prior
 * event's `hash` (the first must be {@link GENESIS_HASH}), and each event's `hash` must equal the
 * recomputed digest of its content. An empty trail is trivially intact.
 *
 * @param events - The audit trail in sequence order.
 * @returns Whether the chain is intact.
 */
export function verifyAuditChain(events: readonly AuditEvent[]): boolean {
  let prevHash = GENESIS_HASH;
  for (const event of events) {
    if (event.prevHash !== prevHash) {
      return false;
    }
    const expected = hashEvent(event, prevHash);
    if (event.hash !== expected) {
      return false;
    }
    prevHash = event.hash;
  }
  return true;
}
