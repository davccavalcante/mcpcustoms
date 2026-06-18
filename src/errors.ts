/**
 * Error model for MCPCustoms, the runtime customs and semantic firewall for Massive
 * Intelligence (IM) agent tool calls.
 *
 * MCPCustoms throws exactly one error class so that host applications can catch and branch on a
 * single type, then dispatch on the stable machine-readable {@link CustomsError.code}. New codes
 * may be added in minor versions, so consumers must treat the code space as open and fall back
 * gracefully on codes they do not recognize.
 *
 * A blocked tool call is NOT an error: it is a {@link import('./types.js').Verdict} with decision
 * `block`. This class is for caller contract violations and unrecoverable state, plus the
 * enforcement throw the guards raise when a host opts into throwing on a blocked call.
 *
 * @packageDocumentation
 */

/**
 * The only error type thrown by MCPCustoms.
 *
 * Invariants:
 * - `name` is always the literal string `'CustomsError'`, safe for cross-realm checks where
 *   `instanceof` fails (multiple bundles, workers, iframes).
 * - `code` is a stable, machine-readable, SCREAMING_SNAKE identifier prefixed with `ERR_`. It
 *   never changes meaning across versions, although new codes may appear in minors.
 * - `message` is human-readable English prose intended for logs, never for parsing.
 */
export class CustomsError extends Error {
  /** Stable machine-readable error code, for example `'ERR_BLOCKED'`. Branch on this, never on `message`. */
  readonly code: string;

  /**
   * @param message - Human-readable description of what went wrong and how to fix it.
   * @param code - Stable machine-readable code, see {@link CustomsError.code}.
   */
  constructor(message: string, code: string) {
    super(message);
    this.name = 'CustomsError';
    this.code = code;
  }

  /**
   * Builds a {@link CustomsError} with code `'ERR_INVALID_INPUT'`.
   *
   * Used for caller-side contract violations: a tool call with no tool name, a non-object
   * arguments map, a malformed policy, an invalid detector registration.
   *
   * @param message - Human-readable description of the invalid input.
   * @returns A new error instance, never thrown by this factory itself.
   */
  static invalid(message: string): CustomsError {
    return new CustomsError(message, 'ERR_INVALID_INPUT');
  }

  /**
   * Builds a {@link CustomsError} with code `'ERR_BLOCKED'`.
   *
   * Thrown by a guard wrapper when a tool call is blocked (or escalated to ask) and the host
   * opted into throwing instead of receiving a verdict. The error carries the offending verdict
   * on {@link CustomsError.verdict} for inspection.
   *
   * @param message - Human-readable description of the block.
   * @returns A new error instance, never thrown by this factory itself.
   */
  static blocked(message: string): CustomsError {
    return new CustomsError(message, 'ERR_BLOCKED');
  }

  /**
   * Builds a {@link CustomsError} with code `'ERR_NOT_FOUND'`.
   *
   * @param message - Human-readable description of what was not found.
   * @returns A new error instance, never thrown by this factory itself.
   */
  static notFound(message: string): CustomsError {
    return new CustomsError(message, 'ERR_NOT_FOUND');
  }

  /**
   * Builds a {@link CustomsError} with code `'ERR_LIMIT_REACHED'`.
   *
   * @param message - Human-readable description of the limit that was hit.
   * @returns A new error instance, never thrown by this factory itself.
   */
  static limit(message: string): CustomsError {
    return new CustomsError(message, 'ERR_LIMIT_REACHED');
  }

  /** The verdict that caused an `ERR_BLOCKED`, attached by the guard wrappers. */
  verdict?: unknown;
}
