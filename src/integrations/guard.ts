/**
 * The framework-agnostic guard: turn a {@link Customs} verdict into enforcement around a tool's
 * execution. Every framework adapter in this package (MCP, Vercel AI SDK, and the generic
 * wrappers) is a thin shape-adapter over this core.
 *
 * The contract is fail-closed: a call proceeds only on an `allow` verdict, or on an `ask` verdict
 * that an explicit {@link GuardOptions.onAsk} approver lets through. A `block`, or an unapproved
 * `ask`, never executes the tool, the guard throws {@link CustomsError} with code `ERR_BLOCKED`
 * and the offending verdict attached.
 *
 * @packageDocumentation
 */

import { CustomsError } from '../errors.js';
import type { Customs, ToolCall, Verdict } from '../types.js';

/** A tool's actual side-effecting execution, deferred until the guard approves the call. */
export type ToolExecutor<R> = () => R | Promise<R>;

/** Options shared by every guard and adapter. */
export interface GuardOptions {
  /**
   * When set, the guard verifies the call's publisher claim against these pinned key(s) via
   * {@link Customs.inspectManifest} instead of the static {@link Customs.inspect}. A missing,
   * untrusted, or invalid signature then contributes a blocking finding.
   */
  readonly trustedKeys?: string | readonly string[];
  /**
   * Observer invoked when a call is blocked, or an `ask` is not approved, just before the guard
   * throws. For logging, metrics, or a user prompt side effect. It does not change the outcome.
   */
  readonly onBlock?: (verdict: Verdict, call: ToolCall) => void;
  /**
   * Approver for `ask` verdicts: return `true` to let the call through, `false` (the default when
   * omitted) to deny it. This is the human, or policy, in the loop. May be async.
   */
  readonly onAsk?: (verdict: Verdict, call: ToolCall) => boolean | Promise<boolean>;
}

/** Builds the `ERR_BLOCKED` error for a denied call, with the verdict attached for inspection. */
function blockedError(verdict: Verdict, call: ToolCall): CustomsError {
  const reason = verdict.decision === 'ask' ? 'was not approved' : 'was blocked';
  const error = CustomsError.blocked(
    `tool call '${call.tool}' ${reason} by MCPCustoms (decision ${verdict.decision}, risk ${verdict.riskScore}).`,
  );
  error.verdict = verdict;
  return error;
}

/**
 * Decides whether an already-computed verdict may proceed, applying the fail-closed enforcement
 * rules and the {@link GuardOptions} hooks. Returns `true` when the call may execute. Throws
 * {@link CustomsError} `ERR_BLOCKED` when it may not.
 *
 * Use this directly when you already hold a verdict (for example from {@link Customs.preview}) and
 * want the same enforcement semantics without re-inspecting.
 *
 * @param verdict - The verdict to enforce.
 * @param call - The call the verdict concerns, for error context and the hooks.
 * @param options - Enforcement hooks, see {@link GuardOptions}.
 * @returns `true` when the call may proceed.
 */
export async function enforceVerdict(
  verdict: Verdict,
  call: ToolCall,
  options: GuardOptions = {},
): Promise<true> {
  if (verdict.decision === 'allow') {
    return true;
  }
  if (verdict.decision === 'ask' && options.onAsk !== undefined) {
    const approved = await options.onAsk(verdict, call);
    if (approved) {
      return true;
    }
  }
  options.onBlock?.(verdict, call);
  throw blockedError(verdict, call);
}

/**
 * Inspects a call with the engine and returns the verdict, honoring {@link GuardOptions.trustedKeys}
 * to choose static inspection or full manifest verification.
 *
 * @param customs - The engine.
 * @param call - The tool call.
 * @param options - Guard options; only `trustedKeys` is read here.
 * @returns The verdict.
 */
export function inspectWith(
  customs: Customs,
  call: ToolCall,
  options: GuardOptions = {},
): Verdict | Promise<Verdict> {
  return options.trustedKeys !== undefined
    ? customs.inspectManifest(call, options.trustedKeys)
    : customs.inspect(call);
}

/**
 * A guard: inspect a tool call, then either run its executor (on an approved verdict) or throw
 * (on a blocked or unapproved one).
 */
export type Guard = <R>(call: ToolCall, execute: ToolExecutor<R>) => Promise<R>;

/**
 * Creates a {@link Guard} bound to an engine and a set of options. The returned function inspects
 * each call and runs `execute` only when the verdict allows (or an `ask` is approved), otherwise it
 * throws and `execute` is never called, so the tool's side effects never happen.
 *
 * @example
 * ```ts
 * import { createCustoms } from '@takk/mcpcustoms';
 * import { createGuard } from '@takk/mcpcustoms/integrations';
 *
 * const guard = createGuard(createCustoms());
 * const result = await guard(
 *   { tool: 'fs.read', args: { path: './notes.txt' } },
 *   () => readFileSync('./notes.txt', 'utf8'),
 * );
 * ```
 *
 * @param customs - The engine to inspect with.
 * @param options - Enforcement options, see {@link GuardOptions}.
 * @returns A guard function.
 */
export function createGuard(customs: Customs, options: GuardOptions = {}): Guard {
  return async <R>(call: ToolCall, execute: ToolExecutor<R>): Promise<R> => {
    const verdict = await inspectWith(customs, call, options);
    await enforceVerdict(verdict, call, options);
    return execute();
  };
}
