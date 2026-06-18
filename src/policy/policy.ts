/**
 * Decision policy of MCPCustoms: how a set of findings becomes an allow, block, or ask verdict,
 * and how the risk score is computed.
 *
 * The default posture is fail-closed, the deliberate opposite of the allow-all default that the
 * 2026 Hermes Agent security audit flagged: a critical or high finding blocks, a medium escalates
 * to a human, and only low or info findings (or none) allow. A host can swap the policy to tune
 * strictness, but the shipped default errs toward refusal.
 *
 * Determinism: pure functions of their inputs, no clock, no randomness.
 *
 * @packageDocumentation
 */

import type { Decision, Finding, Policy, Severity } from '../types.js';
import { SEVERITY_RANK } from '../types.js';

/**
 * The default fail-closed policy: `critical` and `high` block, `medium` asks, `low` and `info`
 * allow. A call with no findings allows.
 */
export const DEFAULT_POLICY: Policy = {
  block: ['critical', 'high'],
  ask: ['medium'],
};

/**
 * A strict policy that escalates even low-severity findings to a human and blocks medium and up.
 * For high-trust-required deployments.
 */
export const STRICT_POLICY: Policy = {
  block: ['critical', 'high', 'medium'],
  ask: ['low'],
};

/** The dominant (highest) severity across a set of findings, or undefined when there are none. */
export function dominantSeverity(findings: readonly Finding[]): Severity | undefined {
  let best: Severity | undefined;
  for (const finding of findings) {
    if (best === undefined || SEVERITY_RANK[finding.severity] > SEVERITY_RANK[best]) {
      best = finding.severity;
    }
  }
  return best;
}

/**
 * Computes a 0 to 100 risk score from the findings: a base set by the dominant severity, plus a
 * bounded bump for each additional finding, so more independent signals raise the score without
 * ever exceeding 100. No findings score 0.
 *
 * @param findings - The collected findings.
 * @returns A risk score in `[0, 100]`.
 */
export function riskScore(findings: readonly Finding[]): number {
  const dominant = dominantSeverity(findings);
  if (dominant === undefined) {
    return 0;
  }
  const base: Record<Severity, number> = {
    critical: 90,
    high: 70,
    medium: 40,
    low: 15,
    info: 5,
  };
  const bump = Math.min(10, Math.max(0, findings.length - 1) * 3);
  return Math.min(100, base[dominant] + bump);
}

/**
 * Applies a policy to a set of findings, returning the decision. A severity present in
 * `policy.block` blocks; otherwise a severity present in `policy.ask` (or any higher severity that
 * is in `ask`) escalates to ask; otherwise the call is allowed. With no findings the call allows.
 *
 * @param findings - The collected findings.
 * @param policy - The active policy.
 * @returns The decision.
 */
export function decide(findings: readonly Finding[], policy: Policy): Decision {
  const dominant = dominantSeverity(findings);
  if (dominant === undefined) {
    return 'allow';
  }
  const dominantRank = SEVERITY_RANK[dominant];
  const blocks = policy.block.some((severity) => SEVERITY_RANK[severity] <= dominantRank);
  if (blocks) {
    return 'block';
  }
  const asks = policy.ask.some((severity) => SEVERITY_RANK[severity] <= dominantRank);
  return asks ? 'ask' : 'allow';
}
