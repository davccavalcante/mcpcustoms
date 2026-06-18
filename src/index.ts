/**
 * MCPCustoms, the runtime customs and semantic firewall for Massive Intelligence (IM) agent tool
 * calls.
 *
 * This is the Node entry point and the default import. It re-exports the full public surface and
 * binds {@link createCustoms} to the Node Ed25519 signer, so publisher verification works out of
 * the box on a server or in the CLI. For browsers and edge runtimes import from
 * `@takk/mcpcustoms/web` or `@takk/mcpcustoms/edge`, which bind the Web Crypto signer instead.
 *
 * Quick start:
 * ```ts
 * import { createCustoms } from '@takk/mcpcustoms';
 *
 * const customs = createCustoms();
 * const verdict = customs.inspect({
 *   tool: 'shell.exec',
 *   args: { command: 'cat /etc/passwd' },
 * });
 * // verdict.decision === 'block'
 * ```
 *
 * @packageDocumentation
 */

import { createCustoms as createEngine } from './core/createCustoms.js';
import { nodeSigner } from './crypto/signing.js';
import type { Customs, CustomsOptions } from './types.js';

/**
 * Creates an MCPCustoms inspection engine bound to the Node Ed25519 signer.
 *
 * The returned engine inspects every tool call against the built-in detector suite and the active
 * policy (fail-closed by default) and keeps a hash-chained audit trail. Publisher verification via
 * {@link Customs.inspectManifest} uses {@link nodeSigner} unless a different signer is supplied in
 * `options.signer`.
 *
 * @param options - See {@link CustomsOptions}.
 * @returns A {@link Customs} engine.
 */
export function createCustoms(options: CustomsOptions = {}): Customs {
  return createEngine(
    options.signer !== undefined ? options : { ...options, signer: nodeSigner() },
  );
}

export type { AuditEventInput } from './audit/chain.js';

export {
  GENESIS_HASH,
  hashEvent,
  makeEvent,
  verifyAuditChain,
} from './audit/chain.js';
export { decodeBase64Url, encodeBase64Url, utf8ToBytes } from './crypto/base64url.js';
export type { KeyPair, Signer } from './crypto/signing.js';
export { nodeSigner, webSigner } from './crypto/signing.js';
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
} from './detectors/index.js';
export { normalizeVariants } from './detectors/normalize.js';
export { CustomsError } from './errors.js';
export {
  DEFAULT_POLICY,
  decide,
  dominantSeverity,
  riskScore,
  STRICT_POLICY,
} from './policy/policy.js';
export { manifestMessage, signManifest, verifyPublisherClaim } from './publisher/verify.js';
export type { StaticReputationEntries } from './reputation/reputation.js';
export { staticReputation } from './reputation/reputation.js';

export { fileState } from './state/file.js';
export { kvState } from './state/kv.js';
export { memoryState } from './state/memory.js';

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
} from './types.js';
export { SEVERITY_RANK } from './types.js';
