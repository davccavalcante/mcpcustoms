/**
 * `@takk/mcpcustoms/web`: the browser entry point.
 *
 * Identical engine to the Node entry, with two differences: {@link createCustoms} binds the Web
 * Crypto Ed25519 signer ({@link webSigner}) instead of the Node one, and this module re-exports
 * only the universal surface, no `node:fs` file backend and no `node:crypto` signer, so a bundler
 * never pulls a Node built-in into a browser build.
 *
 * Inspection itself is synchronous and platform-free; only {@link Customs.inspectManifest}
 * (publisher verification) needs the Web Crypto signer, available in modern browsers.
 *
 * @example
 * ```ts
 * import { createCustoms } from '@takk/mcpcustoms/web';
 *
 * const customs = createCustoms();
 * const verdict = customs.inspect({ tool: 'dom.write', args: { html: userInput } });
 * ```
 *
 * @packageDocumentation
 */

import { createCustoms as createEngine } from '../core/createCustoms.js';
import { webSigner } from '../crypto/signing.js';
import type { Customs, CustomsOptions } from '../types.js';

/**
 * Creates an MCPCustoms inspection engine bound to the Web Crypto Ed25519 signer, for browsers and
 * other Web Crypto runtimes.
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
