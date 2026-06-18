import { describe, expect, it } from 'vitest';
import type { AuditEventInput } from '../src/audit/chain.js';
import { GENESIS_HASH, hashEvent, makeEvent, verifyAuditChain } from '../src/audit/chain.js';
import type { AuditEvent } from '../src/types.js';

const input = (sequence: number): AuditEventInput => ({
  sequence,
  at: 1000 + sequence,
  kind: 'inspect.allow',
  tool: 'demo.tool',
  callId: `call_${sequence}`,
  decision: 'allow',
  riskScore: 0,
  detail: 'clean',
});

/** Builds a valid chain of `count` events. */
function chain(count: number): AuditEvent[] {
  const events: AuditEvent[] = [];
  let prev = GENESIS_HASH;
  for (let sequence = 1; sequence <= count; sequence += 1) {
    const event = makeEvent(input(sequence), prev);
    events.push(event);
    prev = event.hash;
  }
  return events;
}

describe('hashEvent', () => {
  it('is deterministic and 16 lowercase hex characters', () => {
    const a = hashEvent(input(1), GENESIS_HASH);
    const b = hashEvent(input(1), GENESIS_HASH);
    expect(a).toBe(b);
    expect(a).toMatch(/^[0-9a-f]{16}$/);
  });

  it('changes when any field changes', () => {
    expect(hashEvent(input(1), GENESIS_HASH)).not.toBe(hashEvent(input(2), GENESIS_HASH));
    expect(hashEvent(input(1), GENESIS_HASH)).not.toBe(hashEvent(input(1), 'ffffffffffffffff'));
  });
});

describe('makeEvent', () => {
  it('links prevHash and freezes the event', () => {
    const first = makeEvent(input(1), GENESIS_HASH);
    expect(first.prevHash).toBe(GENESIS_HASH);
    expect(Object.isFrozen(first)).toBe(true);
    const second = makeEvent(input(2), first.hash);
    expect(second.prevHash).toBe(first.hash);
  });
});

describe('verifyAuditChain', () => {
  it('accepts an empty chain and a valid chain', () => {
    expect(verifyAuditChain([])).toBe(true);
    expect(verifyAuditChain(chain(5))).toBe(true);
  });

  it('rejects a broken prevHash link', () => {
    const events = chain(3);
    const tampered = [
      events[0],
      { ...events[1], prevHash: 'deadbeefdeadbeef' },
      events[2],
    ] as AuditEvent[];
    expect(verifyAuditChain(tampered)).toBe(false);
  });

  it('rejects a mutated payload whose hash no longer matches', () => {
    const events = chain(3);
    const tampered = [...events];
    tampered[1] = { ...events[1], riskScore: 99 } as AuditEvent;
    expect(verifyAuditChain(tampered)).toBe(false);
  });
});
