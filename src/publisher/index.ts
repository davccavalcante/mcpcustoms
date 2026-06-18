/**
 * `@takk/mcpcustoms/publisher`: the publisher trust layer.
 *
 * A publisher signs a tool's canonical, version-locked manifest (tool name, publisher id, version)
 * with an Ed25519 key. At inspection time {@link Customs.inspectManifest} verifies that signature
 * against a pinned trust set, so a tool cannot be swapped, re-versioned, or impersonated behind a
 * trusted name without detection. This module bundles everything a publisher or a verifier needs:
 * the canonical manifest function, the sign and verify helpers, the Node and Web signers, and a
 * one-call key-pair generator.
 *
 * The verifier pins keys out of band (from a key server, a config file, an allowlist) and passes
 * them to {@link Customs.inspectManifest}. Trust comes from the pin, never from the claim itself.
 *
 * @example Publisher side: generate a key, sign a tool.
 * ```ts
 * import { generatePublisherKeyPair, signManifest } from '@takk/mcpcustoms/publisher';
 * import { nodeSigner } from '@takk/mcpcustoms';
 *
 * const signer = nodeSigner();
 * const keyPair = await generatePublisherKeyPair(signer);
 * const publisher = await signManifest('fs.read', 'acme', '1.4.2', signer, keyPair);
 * // attach `publisher` to the tool call; publish keyPair.publicKey out of band
 * ```
 *
 * @example Verifier side: pin the key, inspect.
 * ```ts
 * import { createCustoms } from '@takk/mcpcustoms';
 *
 * const customs = createCustoms();
 * const verdict = await customs.inspectManifest(call, [trustedPublicKey]);
 * ```
 *
 * @packageDocumentation
 */

import type { KeyPair, Signer } from '../crypto/signing.js';

/**
 * Generates a fresh Ed25519 publisher key pair with the given signer. The public key is pinned by
 * verifiers; the private key signs manifests and must be kept secret.
 *
 * A thin, named wrapper over {@link Signer.generateKeyPair} so publisher code reads in domain
 * terms.
 *
 * @param signer - The Ed25519 signer, {@link nodeSigner} on a server or {@link webSigner} in a
 *   browser or edge runtime.
 * @returns A new {@link KeyPair}.
 */
export function generatePublisherKeyPair(signer: Signer): Promise<KeyPair> {
  return signer.generateKeyPair();
}

export type { KeyPair, Signer } from '../crypto/signing.js';
export { nodeSigner, webSigner } from '../crypto/signing.js';
export type { Finding, PublisherClaim, ToolCall } from '../types.js';
export { manifestMessage, signManifest, verifyPublisherClaim } from './verify.js';
