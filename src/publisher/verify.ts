/**
 * Publisher signature verification for MCPCustoms: the cryptographic layer that binds a tool to a
 * version and a publisher key, so an attacker cannot swap a tool's code or version behind a trusted
 * name.
 *
 * The signed manifest covers the tool name, the publisher id, and the version, in a fixed canonical
 * order, so a signature is version-locked: re-publishing the same tool name at a different version,
 * or under a different publisher, requires a fresh signature from the pinned key. Verification is
 * against a TRUST ANCHOR: a set of issuer public keys the verifier pins out of band. A claim signed
 * by any other key is rejected. Without a pinned key there is no verifiable publisher, only a
 * self-asserted one.
 *
 * @packageDocumentation
 */

import type { KeyPair, Signer } from '../crypto/signing.js';
import type { Finding, PublisherClaim, ToolCall } from '../types.js';

/**
 * The canonical, version-locked manifest string a publisher signs: tool name, publisher id, and
 * version, newline-joined in a fixed order so signing and verification never disagree.
 *
 * @param tool - The tool name.
 * @param publisherId - The publisher identifier.
 * @param version - The tool version.
 * @returns The canonical message to sign or verify.
 */
export function manifestMessage(tool: string, publisherId: string, version: string): string {
  return [tool, publisherId, version].join('\n');
}

/** Normalizes a trust anchor to a list and tests membership of a presented key. */
function isTrustedKey(publicKey: string, trusted: string | readonly string[]): boolean {
  const keys = typeof trusted === 'string' ? [trusted] : trusted;
  return keys.includes(publicKey);
}

/**
 * Signs a tool's manifest, producing the detached signature a {@link PublisherClaim} carries.
 *
 * @param tool - The tool name.
 * @param publisherId - The publisher identifier.
 * @param version - The tool version.
 * @param signer - The Ed25519 signer.
 * @param keyPair - The publisher key pair; its public key goes into the claim.
 * @returns A {@link PublisherClaim} ready to attach to a tool call.
 */
export async function signManifest(
  tool: string,
  publisherId: string,
  version: string,
  signer: Signer,
  keyPair: KeyPair,
): Promise<PublisherClaim> {
  const signature = await signer.sign(
    manifestMessage(tool, publisherId, version),
    keyPair.privateKey,
  );
  return { id: publisherId, version, publicKey: keyPair.publicKey, signature };
}

/**
 * Verifies a tool call's publisher claim against a pinned trust set, returning a {@link Finding}
 * describing the problem, or `null` when the claim is present, trusted, and valid.
 *
 * The finding severities encode the failure: a missing claim is `high` (unsigned publisher), an
 * untrusted or invalid signature is `critical` (impersonation or forgery). Never throws.
 *
 * @param call - The tool call whose publisher to verify.
 * @param signer - The Ed25519 signer to verify with.
 * @param trustedKeys - The pinned publisher public key(s), obtained out of band.
 * @returns A finding, or `null` when verification passes.
 */
export async function verifyPublisherClaim(
  call: ToolCall,
  signer: Signer,
  trustedKeys: string | readonly string[],
): Promise<Finding | null> {
  const claim = call.publisher;
  if (claim === undefined) {
    return {
      detector: 'publisher.signature',
      category: 'unsigned-publisher',
      severity: 'high',
      message: 'tool call carries no publisher signature; provenance is unverifiable',
    };
  }
  if (!isTrustedKey(claim.publicKey, trustedKeys)) {
    return {
      detector: 'publisher.signature',
      category: 'untrusted-publisher',
      severity: 'critical',
      message: 'publisher key is not in the pinned trust set (possible impersonation)',
      evidence: claim.id,
    };
  }
  const message = manifestMessage(call.tool, claim.id, claim.version);
  const ok = await signer.verify(message, claim.signature, claim.publicKey);
  if (!ok) {
    return {
      detector: 'publisher.signature',
      category: 'invalid-signature',
      severity: 'critical',
      message: 'publisher signature does not verify for this tool, publisher, and version',
      evidence: `${claim.id}@${claim.version}`,
    };
  }
  return null;
}
