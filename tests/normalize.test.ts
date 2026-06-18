import { describe, expect, it } from 'vitest';
import { normalizeVariants } from '../src/detectors/normalize.js';

/** Standard base64 of a UTF-8 string. */
function base64(text: string): string {
  return Buffer.from(text, 'utf8').toString('base64');
}

/** True when some variant contains the needle. */
function someContains(variants: readonly string[], needle: string): boolean {
  return variants.some((variant) => variant.includes(needle));
}

describe('normalizeVariants', () => {
  it('always returns the original value first', () => {
    expect(normalizeVariants('abc')[0]).toBe('abc');
  });

  it('produces no extra variants for a plain clean string', () => {
    expect(normalizeVariants('hello world')).toEqual(['hello world']);
  });

  it('percent-decodes an encoded value', () => {
    expect(someContains(normalizeVariants('a%2F..%2Fb'), 'a/../b')).toBe(true);
  });

  it('decodes an embedded base64 run and appends it', () => {
    const variants = normalizeVariants(`echo ${base64('rm -rf /tmp')} | sh`);
    expect(someContains(variants, 'rm -rf /tmp')).toBe(true);
  });

  it('strips zero-width separators', () => {
    expect(someContains(normalizeVariants('r\u200bm'), 'rm')).toBe(true);
  });

  it('folds Unicode fullwidth forms to ASCII', () => {
    expect(someContains(normalizeVariants('ＡＢＣ'), 'ABC')).toBe(true);
  });

  it('undoes double encoding within the depth bound', () => {
    const variants = normalizeVariants(base64(encodeURIComponent('rm -rf /tmp')));
    expect(someContains(variants, 'rm -rf /tmp')).toBe(true);
  });

  it('stays bounded and never throws on a large adversarial input', () => {
    const big = `${'A'.repeat(50000)}%2F${'B'.repeat(50000)}`;
    const variants = normalizeVariants(big);
    expect(variants.length).toBeLessThanOrEqual(16);
    expect(variants[0]).toBe(big);
  });

  it('does not manufacture printable text from random short tokens', () => {
    // A short hex-like token is not decoded into a payload (kept bounded and conservative).
    const variants = normalizeVariants('id=4a7f');
    expect(variants).toEqual(['id=4a7f']);
  });
});
