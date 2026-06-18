/**
 * `@takk/mcpcustoms/edge`: the edge-runtime entry point (Cloudflare Workers, Vercel Edge, Deno,
 * and similar Web Crypto runtimes).
 *
 * Like the {@link import('../web/index.js')} entry it binds the Web Crypto signer, and it adds the
 * {@link kvState} backend so a worker can persist the audit trail in a structural key-value store
 * (Workers KV, Upstash, Redis over HTTP) across the short-lived invocations typical of the edge.
 * No `node:fs` and no `node:crypto` are pulled into the bundle.
 *
 * @example Worker with a KV-backed audit trail.
 * ```ts
 * import { createCustoms } from '@takk/mcpcustoms/edge';
 * import { kvState } from '@takk/mcpcustoms/edge';
 *
 * export default {
 *   async fetch(request, env) {
 *     const customs = createCustoms({ state: kvState(env.AUDIT_KV) });
 *     await customs.flush();
 *     // inspect calls, then persist
 *   },
 * };
 * ```
 *
 * @packageDocumentation
 */

import { createCustoms as createEngine } from '../core/createCustoms.js';
import { webSigner } from '../crypto/signing.js';
import type { Customs, CustomsOptions } from '../types.js';

/**
 * Creates an MCPCustoms inspection engine bound to the Web Crypto Ed25519 signer, for edge
 * runtimes.
 *
 * @param options - See {@link CustomsOptions}.
 * @returns A {@link Customs} engine.
 */
export function createCustoms(options: CustomsOptions = {}): Customs {
  return createEngine(options.signer !== undefined ? options : { ...options, signer: webSigner() });
}

export type { AuditEventInput } from '../audit/chain.js';

export {
  GENESIS_HASH,
  hashEvent,
  makeEvent,
  verifyAuditChain,
} from '../audit/chain.js';
export { decodeBase64Url, encodeBase64Url, utf8ToBytes } from '../crypto/base64url.js';
export type { KeyPair, Signer } from '../crypto/signing.js';
export { webSigner } from '../crypto/signing.js';
export {
  commandInjectionDetector,
  DEFAULT_DETECTORS,
  pathTraversalDetector,
  promptInjectionDetector,
  secretExfiltrationDetector,
  sideEffectOverreachDetector,
  sqlInjectionDetector,
  stringLeaves,
  toolPoisoningDetector,
} from '../detectors/index.js';
export { normalizeVariants } from '../detectors/normalize.js';
export { CustomsError } from '../errors.js';
export {
  DEFAULT_POLICY,
  decide,
  dominantSeverity,
  riskScore,
  STRICT_POLICY,
} from '../policy/policy.js';
export { manifestMessage, signManifest, verifyPublisherClaim } from '../publisher/verify.js';
export type { StaticReputationEntries } from '../reputation/reputation.js';
export { staticReputation } from '../reputation/reputation.js';

export { kvState } from '../state/kv.js';
export { memoryState } from '../state/memory.js';

export type {
  AuditEvent,
  AuditKind,
  AuditOptions,
  Customs,
  CustomsOptions,
  CustomsStats,
  Decision,
  Detector,
  Finding,
  KvLike,
  Policy,
  PublisherClaim,
  RegisteredDetector,
  ReputationSource,
  ReputationStatus,
  ReputationVerdict,
  Severity,
  SideEffect,
  StateBackend,
  StateSnapshot,
  TelemetryEvent,
  TelemetryListener,
  ToolCall,
  Verdict,
} from '../types.js';
export { SEVERITY_RANK } from '../types.js';
