import { describe, expect, it } from 'vitest';
import { combineKeys, fnv1a64 } from '../src/stats/hash.js';

describe('fnv1a64', () => {
  it('is deterministic and fixed-width 16 hex characters', () => {
    expect(fnv1a64('mcpcustoms')).toBe(fnv1a64('mcpcustoms'));
    expect(fnv1a64('mcpcustoms')).toMatch(/^[0-9a-f]{16}$/);
    expect(fnv1a64('a')).not.toBe(fnv1a64('b'));
  });

  it('zero-pads short digests to 16 characters', () => {
    for (const value of ['', 'x', 'tool', 'a longer string of input']) {
      expect(fnv1a64(value)).toHaveLength(16);
    }
  });
});

describe('combineKeys', () => {
  it('separates part boundaries so concatenation-equal inputs differ', () => {
    expect(combineKeys(['ab', 'c'])).not.toBe(combineKeys(['a', 'bc']));
  });

  it('is deterministic for the same parts', () => {
    expect(combineKeys(['x', 'y', 'z'])).toBe(combineKeys(['x', 'y', 'z']));
  });
});
