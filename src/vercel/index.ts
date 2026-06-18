/**
 * `@takk/mcpcustoms/vercel`: guard Vercel AI SDK tools.
 *
 * The AI SDK describes a tool as an object with a `description`, a parameter schema
 * (`inputSchema` in v5, `parameters` in v4), and an `execute(args)` function, passed to
 * `generateText` and `streamText` as a record keyed by tool name. {@link guardVercelTools} wraps
 * such a record so every tool's `execute` is inspected by MCPCustoms first: a blocked call throws
 * before the tool runs, which the SDK surfaces as a tool error to the model rather than executing
 * the side effect.
 *
 * The tool shape is matched structurally, so this entry never imports the `ai` package and stays
 * compatible across AI SDK versions. Tools without an `execute` (client-side or
 * human-in-the-loop tools) are passed through untouched.
 *
 * @example
 * ```ts
 * import { generateText } from 'ai';
 * import { createCustoms } from '@takk/mcpcustoms';
 * import { guardVercelTools } from '@takk/mcpcustoms/vercel';
 *
 * const customs = createCustoms();
 * await generateText({
 *   model,
 *   tools: guardVercelTools(customs, { readFile, runShell }),
 *   prompt,
 * });
 * ```
 *
 * @packageDocumentation
 */

import type { GuardOptions } from '../integrations/guard.js';
import { createGuard } from '../integrations/guard.js';
import type { Customs, ToolCall } from '../types.js';

/**
 * The structural shape of a Vercel AI SDK tool this adapter understands. Extra fields are
 * preserved when the tool is wrapped.
 */
export interface VercelTool {
  /** Natural-language tool description, scanned for tool poisoning. */
  readonly description?: string;
  /** Parameter schema in AI SDK v5. */
  readonly inputSchema?: unknown;
  /** Parameter schema in AI SDK v4. */
  readonly parameters?: unknown;
  /** The tool's implementation. Absent for client-side or human-in-the-loop tools. */
  readonly execute?: (args: unknown, options?: unknown) => unknown;
  readonly [key: string]: unknown;
}

/** Options for the Vercel adapter. */
export interface VercelGuardOptions extends GuardOptions {
  /**
   * Overrides how a tool name and arguments become a {@link ToolCall}. The default uses the tool
   * name, the arguments, and the tool's `description` (so the tool-poisoning detector sees it).
   */
  readonly toToolCall?: (
    toolName: string,
    args: Record<string, unknown>,
    tool: VercelTool,
  ) => ToolCall;
}

/** Coerces arbitrary tool arguments to the object shape {@link ToolCall} requires. */
function coerceArgs(args: unknown): Record<string, unknown> {
  if (typeof args === 'object' && args !== null && !Array.isArray(args)) {
    return args as Record<string, unknown>;
  }
  return { value: args };
}

/** The default mapping from a Vercel tool to a {@link ToolCall}. */
function defaultToToolCall(
  toolName: string,
  args: Record<string, unknown>,
  tool: VercelTool,
): ToolCall {
  return {
    tool: toolName,
    args,
    ...(typeof tool.description === 'string' ? { description: tool.description } : {}),
  };
}

/**
 * Wraps a single Vercel AI SDK tool so its `execute` is guarded by MCPCustoms. A tool without an
 * `execute` function is returned unchanged.
 *
 * @param customs - The engine to inspect with.
 * @param toolName - The tool's name, used as the {@link ToolCall.tool}.
 * @param tool - The Vercel tool object.
 * @param options - Adapter and enforcement options.
 * @returns A tool of the same shape with a guarded `execute`.
 */
export function guardVercelTool<T extends VercelTool>(
  customs: Customs,
  toolName: string,
  tool: T,
  options: VercelGuardOptions = {},
): T {
  const execute = tool.execute;
  if (typeof execute !== 'function') {
    return tool;
  }
  const guard = createGuard(customs, options);
  const toToolCall = options.toToolCall ?? defaultToToolCall;
  const guardedExecute = (args: unknown, execOptions?: unknown): Promise<unknown> =>
    guard(toToolCall(toolName, coerceArgs(args), tool), () => execute(args, execOptions));
  return { ...tool, execute: guardedExecute };
}

/**
 * Wraps every tool in a Vercel AI SDK tools record with {@link guardVercelTool}, returning a new
 * record of the same shape ready to pass to `generateText` or `streamText`.
 *
 * @param customs - The engine to inspect with.
 * @param tools - The tools record, keyed by tool name.
 * @param options - Adapter and enforcement options.
 * @returns A new guarded tools record.
 */
export function guardVercelTools<T extends Record<string, VercelTool>>(
  customs: Customs,
  tools: T,
  options: VercelGuardOptions = {},
): T {
  const out: Record<string, VercelTool> = {};
  for (const [name, tool] of Object.entries(tools)) {
    out[name] = guardVercelTool(customs, name, tool, options);
  }
  return out as T;
}

export type { GuardOptions } from '../integrations/guard.js';
export type { Customs, ToolCall, Verdict } from '../types.js';
