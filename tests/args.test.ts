import { describe, expect, it } from 'vitest';
import { flagPresent, parseArgs, readBoolean, readNumber, readString } from '../src/cli/args.js';

describe('parseArgs', () => {
  it('binds --key value, --key=value, and bare flags', () => {
    const args = parseArgs(['--name', 'value', '--inline=x=y', '--bare']);
    expect(args.flags.name).toBe('value');
    expect(args.flags.inline).toBe('x=y');
    expect(args.flags.bare).toBe(true);
  });

  it('does not consume a following flag as a value', () => {
    const args = parseArgs(['--key', '--other', 'v']);
    expect(args.flags.key).toBe(true);
    expect(args.flags.other).toBe('v');
  });

  it('treats tokens after -- as positionals and keeps a lone dash positional', () => {
    const args = parseArgs(['cmd', '-', '--', '--not-a-flag', 'tail']);
    expect(args.positionals).toEqual(['cmd', '-', '--not-a-flag', 'tail']);
  });

  it('keeps the last occurrence of a repeated flag', () => {
    expect(parseArgs(['--p', 'a', '--p', 'b']).flags.p).toBe('b');
  });
});

describe('flag readers', () => {
  const args = parseArgs(['--str', 'hello', '--bare', '--num', '42', '--bad', 'nope']);

  it('reads strings, booleans, and presence', () => {
    expect(readString(args, 'str')).toBe('hello');
    expect(readString(args, 'bare')).toBeUndefined();
    expect(readBoolean(args, 'bare')).toBe(true);
    expect(flagPresent(args, 'missing')).toBe(false);
  });

  it('reads numbers with a fallback and rejects non-numbers', () => {
    expect(readNumber(args, 'num', 0)).toBe(42);
    expect(readNumber(args, 'missing', 7)).toBe(7);
    expect(readNumber(args, 'bad', 0)).toBeUndefined();
    expect(readNumber(args, 'bare', 0)).toBeUndefined();
  });
});
