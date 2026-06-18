/**
 * Detection-time input normalization for MCPCustoms.
 *
 * Static pattern matchers are trivially evaded by obfuscating a payload: base64-encode it,
 * percent-encode it, split it with zero-width characters, or render it in Unicode compatibility
 * forms. A regex over the raw argument never sees the real string. This module closes that gap: it
 * produces a small, bounded set of decoded and folded VIEWS of a value, so a detector can run its
 * patterns over every plausible decoding, not just the literal text.
 *
 * Everything here is pure, deterministic, dependency-free, and bounded (capped depth, count, and
 * length) so it cannot be turned into a denial of service. It is conservative on purpose: a base64
 * run is only decoded when it decodes to mostly-printable text, to avoid manufacturing matches out
 * of random binary. Normalization is defense-in-depth against common obfuscation, not a guarantee
 * that every possible encoding is undone.
 *
 * @packageDocumentation
 */

/** Zero-width, bidi, and BOM code points that can split a payload invisibly. */
const INVISIBLE = /[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]/g;

/** Base64-shaped runs long enough to plausibly carry a real payload (standard or URL-safe). */
const BASE64_RUN = /[A-Za-z0-9+/_-]{12,}={0,2}/g;

/** The standard base64 alphabet, used to decode runs after folding URL-safe characters. */
const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Maximum decoded/folded views kept per input, to bound work. */
const MAX_VARIANTS = 16;

/** Inputs longer than this skip the decoding layers (only folded), to bound work. */
const MAX_DECODE_LENGTH = 16384;

/**
 * Unicode-folds a value: NFKC normalization (collapses fullwidth and compatibility forms to their
 * ASCII equivalents), removal of invisible separators, and collapse of any whitespace run to a
 * single space. Returns the folded string, which may equal the input.
 */
function foldUnicode(value: string): string {
  return value.normalize('NFKC').replace(INVISIBLE, '').replace(/\s+/g, ' ');
}

/** Percent-decodes a value when it contains an escape and decoding changes it; else undefined. */
function tryPercentDecode(value: string): string | undefined {
  if (!value.includes('%')) {
    return undefined;
  }
  try {
    const decoded = decodeURIComponent(value);
    return decoded === value ? undefined : decoded;
  } catch {
    return undefined;
  }
}

/** Decodes a single base64 (standard or URL-safe) run to bytes, or undefined when malformed. */
function decodeBase64ToBytes(run: string): Uint8Array | undefined {
  const clean = run.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (clean.length < 8 || clean.length % 4 === 1) {
    return undefined;
  }
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of clean) {
    const value = BASE64_ALPHABET.indexOf(char);
    if (value < 0) {
      return undefined;
    }
    buffer = (buffer << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  return Uint8Array.from(out);
}

/** True when `text` is at least 85 percent printable ASCII (a real decoding, not binary noise). */
function isMostlyPrintable(text: string): boolean {
  if (text.length === 0) {
    return false;
  }
  let printable = 0;
  for (const char of text) {
    const code = char.codePointAt(0);
    if (code === undefined) {
      continue;
    }
    if (code === 9 || code === 10 || code === 13 || (code >= 32 && code < 127)) {
      printable += 1;
    }
  }
  return printable / text.length >= 0.85;
}

/**
 * Decodes every mostly-printable base64 run embedded in `value` and appends the decodings to the
 * original, so a detector sees both the wrapper and the hidden payload. Returns undefined when no
 * run decoded to printable text.
 */
function decodeBase64Runs(value: string): string | undefined {
  const decoder = new TextDecoder('utf-8', { fatal: false });
  const parts: string[] = [];
  for (const match of value.matchAll(BASE64_RUN)) {
    const bytes = decodeBase64ToBytes(match[0]);
    if (bytes === undefined) {
      continue;
    }
    const text = decoder.decode(bytes);
    if (isMostlyPrintable(text)) {
      parts.push(text);
    }
  }
  return parts.length === 0 ? undefined : `${value} ${parts.join(' ')}`;
}

/**
 * Produces the bounded set of decoded and folded views of `value`, always including the original
 * first. A detector runs its patterns over each view so that base64-, percent-, and
 * Unicode-obfuscated payloads are caught by the same patterns as the literal text.
 *
 * Determinism: pure function of the input. Bounded: at most {@link MAX_VARIANTS} views, decoding
 * layers skipped for inputs longer than {@link MAX_DECODE_LENGTH}.
 *
 * @param value - The string to expand.
 * @param maxDepth - How many decode-and-fold passes to apply (default 2, to undo double encoding).
 * @returns The views, `[0]` is always the original `value`.
 */
export function normalizeVariants(value: string, maxDepth = 2): string[] {
  const seen = new Set<string>([value]);
  const order: string[] = [value];
  let frontier: string[] = [value];
  for (let depth = 0; depth < maxDepth && order.length < MAX_VARIANTS; depth += 1) {
    const next: string[] = [];
    for (const current of frontier) {
      const candidates =
        current.length > MAX_DECODE_LENGTH
          ? [foldUnicode(current)]
          : [foldUnicode(current), tryPercentDecode(current), decodeBase64Runs(current)];
      for (const candidate of candidates) {
        if (candidate === undefined || candidate === current || seen.has(candidate)) {
          continue;
        }
        if (order.length >= MAX_VARIANTS) {
          break;
        }
        seen.add(candidate);
        order.push(candidate);
        next.push(candidate);
      }
    }
    if (next.length === 0) {
      break;
    }
    frontier = next;
  }
  return order;
}
