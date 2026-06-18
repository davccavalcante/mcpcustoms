/**
 * `@takk/mcpcustoms/integrations`: the framework-agnostic guard core plus generic tool wrappers.
 *
 * Most agent frameworks (Mastra, LangChain, Hermes Agent, a bespoke loop) describe a tool as some
 * metadata plus an `execute(args)` function. To put MCPCustoms in front of any of them you need
 * exactly two things: a way to turn that tool's arguments into a {@link ToolCall}, and the guard
 * to inspect it before the real `execute` runs. {@link guardTool} packages both. The dedicated
 * `@takk/mcpcustoms/mcp` and `@takk/mcpcustoms/vercel` entries are thin presets over this same
 * core for those two specific tool shapes.
 *
 * Nothing here imports a framework or a sibling package, so the entry stays dependency-free and
 * universal; you supply the small mapping from your tool's arguments to a {@link ToolCall}.
 *
 * @example Guard a Mastra-style tool.
 * ```ts
 * import { createCustoms } from '@takk/mcpcustoms';
 * import { guardTool } from '@takk/mcpcustoms/integrations';
 *
 * const customs = createCustoms();
 * const guardedExecute = guardTool(
 *   customs,
 *   (args) => ({ tool: 'fs.read', args }),
 *   async (args) => readFile(args.path, 'utf8'),
 * );
 * // hand `guardedExecute` to the framework in place of the raw execute
 * ```
 *
 * @packageDocumentation
 */

import type { Customs, ToolCall } from '../types.js';
import type { GuardOptions } from './guard.js';
import { createGuard } from './guard.js';

export type { Customs, Finding, ToolCall, Verdict } from '../types.js';
export type { Guard, GuardOptions, ToolExecutor } from './guard.js';
export {
  createGuard,
  enforceVerdict,
  inspectWith,
} from './guard.js';

/** Maps a tool executor's argument object to the {@link ToolCall} that MCPCustoms inspects. */
export type ToToolCall<A> = (args: A) => ToolCall;

/**
 * Wraps a framework tool's `execute(args)` function in a guard. The returned function inspects the
 * call (built from `args` by `toToolCall`) before the original `execute` runs, and throws
 * {@link CustomsError} `ERR_BLOCKED` instead of executing when the verdict denies the call.
 *
 * The original `execute` is invoked with the original `args`, untouched, only after the call is
 * approved, so the side effects never run for a blocked call.
 *
 * @param customs - The engine to inspect with.
 * @param toToolCall - Builds the {@link ToolCall} from the tool's arguments.
 * @param execute - The tool's real implementation.
 * @param options - Enforcement options, see {@link GuardOptions}.
 * @returns A guarded function with the same call signature as `execute`.
 */
export function guardTool<A, R>(
  customs: Customs,
  toToolCall: ToToolCall<A>,
  execute: (args: A) => R | Promise<R>,
  options: GuardOptions = {},
): (args: A) => Promise<R> {
  const guard = createGuard(customs, options);
  return (args: A): Promise<R> => guard(toToolCall(args), () => execute(args));
}
