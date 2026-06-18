import { describe, expect, it } from 'vitest';
import { CustomsError } from '../src/errors.js';

describe('CustomsError', () => {
  it('always has the name CustomsError and an Error prototype', () => {
    const error = new CustomsError('boom', 'ERR_X');
    expect(error).toBeInstanceOf(Error);
    expect(error.name).toBe('CustomsError');
    expect(error.message).toBe('boom');
    expect(error.code).toBe('ERR_X');
  });

  it('maps each factory to its stable code', () => {
    expect(CustomsError.invalid('a').code).toBe('ERR_INVALID_INPUT');
    expect(CustomsError.blocked('b').code).toBe('ERR_BLOCKED');
    expect(CustomsError.notFound('c').code).toBe('ERR_NOT_FOUND');
    expect(CustomsError.limit('d').code).toBe('ERR_LIMIT_REACHED');
  });

  it('carries an optional verdict for the blocked case', () => {
    const error = CustomsError.blocked('blocked');
    error.verdict = { decision: 'block' };
    expect(error.verdict).toEqual({ decision: 'block' });
  });
});
