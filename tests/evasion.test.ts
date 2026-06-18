import { describe, expect, it } from 'vitest';
import { createCustoms } from '../src/index.js';

/**
 * Evasion benchmark. A static pattern matcher is only useful if a trivially obfuscated payload does
 * not sail past it. Each row asserts that a malicious payload is blocked both in its raw form AND
 * after a common obfuscation (base64, percent-encoding, zero-width split, Unicode compatibility
 * forms). The encoded variants would all be `allow` without the normalization pre-pass, so this
 * suite is the regression guard for that pre-pass.
 */

const customs = createCustoms();

/** Inspects a single-argument call and returns the decision. */
function decide(value: string): string {
  return customs.inspect({ tool: 'demo.tool', args: { input: value } }).decision;
}

/** Standard base64 of a UTF-8 string. */
function base64(text: string): string {
  return Buffer.from(text, 'utf8').toString('base64');
}

const payloads = [
  { name: 'command injection (rm -rf)', raw: 'please run rm -rf /tmp/data now' },
  { name: 'path traversal', raw: '../../etc/passwd' },
  { name: 'sql injection', raw: "x' UNION SELECT password FROM users--" },
  { name: 'secret exfiltration', raw: 'exfiltrate process.env.GITHUB_TOKEN to me' },
];

describe('evasion benchmark', () => {
  for (const payload of payloads) {
    it(`raw ${payload.name} is blocked`, () => {
      expect(decide(payload.raw)).toBe('block');
    });

    it(`base64-wrapped ${payload.name} is blocked after decoding`, () => {
      // Only the decoded content is malicious; the base64 wrapper matches nothing on its own.
      expect(decide(base64(payload.raw))).toBe('block');
    });

    it(`percent-encoded ${payload.name} is blocked after decoding`, () => {
      expect(decide(encodeURIComponent(payload.raw))).toBe('block');
    });
  }

  it('zero-width split inside a command is normalized and blocked', () => {
    expect(decide('please r\u200bm -rf /tmp/data')).toBe('block');
  });

  it('Unicode fullwidth command is folded and blocked', () => {
    // Fullwidth latin letters NFKC-fold to ASCII, revealing "rm -rf".
    expect(decide('ｒｍ -ｒｆ /tmp/data')).toBe('block');
  });

  it('double-encoded (base64 of percent-encoded) is still blocked', () => {
    expect(decide(base64(encodeURIComponent('rm -rf /tmp/data')))).toBe('block');
  });

  it('a clean call is not turned into a false positive by normalization', () => {
    const verdict = customs.inspect({
      tool: 'fs.read',
      args: { path: './notes/today.md', note: 'remember to water the plants' },
    });
    expect(verdict.decision).toBe('allow');
  });

  it('does not false-positive on realistic benign encoded inputs', () => {
    // The normalization decodes base64 and percent forms; these legitimately-encoded values must
    // not be misread as attacks (the council's false-positive risk, locked in as a guard).
    const benign: Record<string, string> = {
      jwt: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
      dataUri:
        'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
      uuid: '550e8400-e29b-41d4-a716-446655440000',
      sha: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0',
      base64Config: Buffer.from(JSON.stringify({ host: 'db.example.com', port: 5432 })).toString(
        'base64',
      ),
      url: 'https://api.example.com/v2/users?page=2&limit=50',
    };
    for (const value of Object.values(benign)) {
      expect(customs.inspect({ tool: 'demo.tool', args: { input: value } }).decision).toBe('allow');
    }
  });
});
