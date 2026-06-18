import { describe, expect, it } from 'vitest';
import {
  DEFAULT_POLICY,
  decide,
  dominantSeverity,
  riskScore,
  STRICT_POLICY,
} from '../src/policy/policy.js';
import type { Finding, Severity } from '../src/types.js';

const finding = (severity: Severity): Finding => ({
  detector: 'test',
  category: 'test',
  severity,
  message: 'test',
});

describe('dominantSeverity', () => {
  it('returns undefined for no findings', () => {
    expect(dominantSeverity([])).toBeUndefined();
  });

  it('returns the single highest severity', () => {
    expect(dominantSeverity([finding('low'), finding('critical'), finding('medium')])).toBe(
      'critical',
    );
  });
});

describe('riskScore', () => {
  it('is 0 with no findings', () => {
    expect(riskScore([])).toBe(0);
  });

  it('uses the dominant base and bumps with additional findings, capped at 100', () => {
    expect(riskScore([finding('info')])).toBe(5);
    expect(riskScore([finding('high')])).toBe(70);
    expect(riskScore([finding('high'), finding('low')])).toBe(73);
    expect(
      riskScore([
        finding('critical'),
        finding('high'),
        finding('high'),
        finding('high'),
        finding('high'),
      ]),
    ).toBe(100);
  });
});

describe('decide with the default fail-closed policy', () => {
  it('allows with no findings', () => {
    expect(decide([], DEFAULT_POLICY)).toBe('allow');
  });

  it('blocks critical and high', () => {
    expect(decide([finding('critical')], DEFAULT_POLICY)).toBe('block');
    expect(decide([finding('high')], DEFAULT_POLICY)).toBe('block');
  });

  it('asks on medium and allows low and info', () => {
    expect(decide([finding('medium')], DEFAULT_POLICY)).toBe('ask');
    expect(decide([finding('low')], DEFAULT_POLICY)).toBe('allow');
    expect(decide([finding('info')], DEFAULT_POLICY)).toBe('allow');
  });
});

describe('decide with the strict policy', () => {
  it('blocks down to medium and asks on low', () => {
    expect(decide([finding('medium')], STRICT_POLICY)).toBe('block');
    expect(decide([finding('low')], STRICT_POLICY)).toBe('ask');
    expect(decide([finding('info')], STRICT_POLICY)).toBe('allow');
  });
});
