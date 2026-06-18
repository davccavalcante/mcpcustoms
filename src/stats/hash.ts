/**
 * Deterministic, non-cryptographic hashing primitives for MCPCustoms: audit-chain digests and
 * call-correlation ids.
 *
 * Everything here is pure, allocation-light, dependency-free, and runs identically in browsers,
 * edge runtimes, workers, and Node. No randomness, no clock, no platform globals, so two
 * processes that fold byte-identical inputs derive byte-identical digests.
 *
 * Security stance: FNV-1a is NOT a cryptographic hash. It is trivially invertible and
 * collision-constructible by an adversary, so values produced by this module must never gate a
 * security decision on their own (authentication, authorization, integrity verification). They
 * exist to give byte-equal inputs equal keys for tamper-evident audit bookkeeping and for
 * correlating a verdict with its call. The verdict, not a hash, gates a tool call; cryptographic
 * provenance is a separate, opt-in layer: the Ed25519 signer in `@takk/mcpcustoms/publisher`,
 * which verifies a tool's signed, version-locked manifest.
 *
 * @packageDocumentation
 */

/**
 * FNV-1a 64-bit offset basis and prime, per the reference parameters published by Fowler,
 * Noll, and Vo (http://www.isthe.com/chongo/tech/comp/fnv/, retrieved June 2026).
 */
const FNV_OFFSET_BASIS = 0xcbf29ce484222325n;
const FNV_PRIME = 0x100000001b3n;
const MASK_64 = 0xffffffffffffffffn;

/**
 * Joins key parts with the ASCII unit separator (U+001F). Hex output is confined to `[0-9a-f]`,
 * so the separator can never occur inside a hash and joined keys cannot collide by
 * concatenation ambiguity ("ab" + "c" versus "a" + "bc").
 */
const KEY_SEPARATOR = '';

/**
 * Core FNV-1a 64-bit loop over the UTF-16 code units of `text`, two bytes per unit, low byte
 * first. Hashing code units directly, instead of UTF-8 bytes, keeps the function free of any
 * encoder dependency and free of per-call allocations, at the cost of producing digests that
 * differ from byte-wise UTF-8 FNV implementations. That is fine: these digests are compared
 * only against other digests produced by this same function.
 */
function fnv1a64Value(text: string): bigint {
  let hash = FNV_OFFSET_BASIS;
  for (let index = 0; index < text.length; index += 1) {
    const unit = text.charCodeAt(index);
    hash ^= BigInt(unit & 0xff);
    hash = (hash * FNV_PRIME) & MASK_64;
    hash ^= BigInt(unit >>> 8);
    hash = (hash * FNV_PRIME) & MASK_64;
  }
  return hash;
}

/**
 * Hashes `text` with FNV-1a 64-bit over its UTF-16 code units (two bytes per code unit, low
 * byte first) and returns the digest as a fixed-width 16-character lowercase hex string.
 *
 * Determinism: pure function of the input, identical across runtimes and runs.
 *
 * Collision odds, non-adversarial inputs: with a 64-bit digest the birthday bound puts the
 * probability of any collision among n distinct inputs at roughly n^2 / 2^65, about 1 in 37
 * million for one million distinct inputs, reaching 50 percent only near 5 billion inputs.
 * Acceptable for audit bookkeeping, where a collision costs at worst one misattributed call
 * correlation, never a wrong security decision (the verdict gates a tool call, not a hash).
 *
 * Non-cryptographic: an adversary can construct collisions at will. Never use the result alone
 * for security decisions, see the module-level security stance.
 *
 * @param text - The string to hash, hashed as-is with no normalization.
 * @returns 16 lowercase hex characters, zero-padded, for example '0a1b2c3d4e5f6789'.
 */
export function fnv1a64(text: string): string {
  return fnv1a64Value(text).toString(16).padStart(16, '0');
}

/**
 * Derives one key from several parts by joining them with a separator that cannot appear in hex
 * output (U+001F) and hashing the joined string with {@link fnv1a64}.
 *
 * The separator guarantees that part boundaries contribute to the digest, so
 * `combineKeys(['ab', 'c'])` and `combineKeys(['a', 'bc'])` differ even though their
 * concatenations are equal. MCPCustoms uses it to chain audit events into a tamper-evident log,
 * folding each event's fields and the prior event's hash into the next digest.
 *
 * Same non-cryptographic caveats and collision odds as {@link fnv1a64}.
 *
 * @param parts - Key components in significance order, empty parts are preserved.
 * @returns 16 lowercase hex characters identifying the part sequence.
 */
export function combineKeys(parts: readonly string[]): string {
  return fnv1a64(parts.join(KEY_SEPARATOR));
}
