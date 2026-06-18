/**
 * `@takk/mcpcustoms/mcp`: guard Model Context Protocol tool calls.
 *
 * MCP carries a tool call as `{ name, arguments }` and a tool definition as
 * `{ name, description, inputSchema, annotations }`. This entry turns either into a
 * {@link ToolCall} and inspects it, so a client, a proxy, or a server can vet a `tools/call`
 * before it executes. It is the literal customs checkpoint of the briefing: every call is
 * inspected at the boundary, independent of which MCP server implements the tool.
 *
 * MCP tool annotations are mapped to declared side effects: a `readOnlyHint` tool declares it only
 * reads, so the side-effect-overreach detector will flag a call whose shape implies a write or a
 * process execution, the exact "tool says read-only but acts otherwise" case. The MCP types are
 * matched structurally, so this entry never imports an MCP SDK.
 *
 * @example Guard a tools/call at the boundary.
 * ```ts
 * import { createCustoms } from '@takk/mcpcustoms';
 * import { guardMcpCall } from '@takk/mcpcustoms/mcp';
 *
 * const customs = createCustoms();
 * const result = await guardMcpCall(
 *   customs,
 *   { name: 'fs.write', arguments: { path: '../../etc/hosts', data: '...' } },
 *   (req) => server.callTool(req),
 *   { tools: toolDefinitions },
 * );
 * // throws ERR_BLOCKED before the write; server.callTool is never reached
 * ```
 *
 * @packageDocumentation
 */

import type { GuardOptions } from '../integrations/guard.js';
import { createGuard } from '../integrations/guard.js';
import type { Customs, SideEffect, ToolCall, Verdict } from '../types.js';

/** The structural shape of an MCP `tools/call` request. */
export interface McpCallToolRequest {
  /** The tool name. */
  readonly name: string;
  /** The call arguments. */
  readonly arguments?: Record<string, unknown>;
  readonly [key: string]: unknown;
}

/** The structural shape of an MCP tool definition (from `tools/list`). */
export interface McpToolDefinition {
  /** The tool name. */
  readonly name: string;
  /** Natural-language description, scanned for tool poisoning. */
  readonly description?: string;
  /** JSON Schema for the tool's arguments. */
  readonly inputSchema?: unknown;
  /** Behavioral hints: `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`. */
  readonly annotations?: Readonly<Record<string, unknown>>;
  readonly [key: string]: unknown;
}

/** Options for the MCP adapter. */
export interface McpGuardOptions extends GuardOptions {
  /** The MCP server id, recorded on the {@link ToolCall.server} for the audit trail. */
  readonly server?: string;
  /**
   * Tool definitions, by name or as a list, used to enrich the call with its description and
   * annotation-derived declared side effects. Without them the call is still inspected, only
   * without the tool-poisoning and overreach signals that need the definition.
   */
  readonly tools?: Readonly<Record<string, McpToolDefinition>> | readonly McpToolDefinition[];
}

/**
 * Derives the declared side effects MCPCustoms enforces from MCP behavioral annotations. A
 * `readOnlyHint` tool declares read-only behavior (plus network when it also sets `openWorldHint`);
 * anything else returns `undefined`, meaning "no declaration to enforce against".
 *
 * @param annotations - The MCP tool annotations.
 * @returns The declared side effects, or `undefined`.
 */
export function sideEffectsFromAnnotations(
  annotations: Readonly<Record<string, unknown>> | undefined,
): readonly SideEffect[] | undefined {
  if (annotations === undefined) {
    return undefined;
  }
  if (annotations.readOnlyHint === true) {
    const declared: SideEffect[] = ['filesystem.read'];
    if (annotations.openWorldHint === true) {
      declared.push('network');
    }
    return declared;
  }
  return undefined;
}

/** Normalizes a tools option to a by-name lookup. */
function indexTools(
  tools: McpGuardOptions['tools'],
): Readonly<Record<string, McpToolDefinition>> | undefined {
  if (tools === undefined) {
    return undefined;
  }
  if (Array.isArray(tools)) {
    const out: Record<string, McpToolDefinition> = {};
    for (const definition of tools) {
      out[definition.name] = definition;
    }
    return out;
  }
  return tools as Readonly<Record<string, McpToolDefinition>>;
}

/**
 * Builds a {@link ToolCall} from an MCP request and an optional tool definition, mapping the
 * definition's annotations to declared side effects.
 *
 * @param request - The MCP `tools/call` request.
 * @param definition - The matching tool definition, when available.
 * @param server - Optional MCP server id for the audit trail.
 * @returns The {@link ToolCall} to inspect.
 */
export function mcpToToolCall(
  request: McpCallToolRequest,
  definition?: McpToolDefinition,
  server?: string,
): ToolCall {
  const declared = sideEffectsFromAnnotations(definition?.annotations);
  return {
    tool: request.name,
    args: request.arguments ?? {},
    ...(definition?.description !== undefined ? { description: definition.description } : {}),
    ...(declared !== undefined ? { declaredSideEffects: declared } : {}),
    ...(server !== undefined ? { server } : {}),
  };
}

/**
 * Inspects an MCP `tools/call` request and returns the verdict, without executing the tool. Use it
 * to vet a call and branch yourself; use {@link guardMcpCall} to inspect and execute in one step.
 *
 * @param customs - The engine.
 * @param request - The MCP request.
 * @param options - Adapter options (`tools`, `server`, `trustedKeys`).
 * @returns The verdict.
 */
export function inspectMcpCall(
  customs: Customs,
  request: McpCallToolRequest,
  options: McpGuardOptions = {},
): Verdict | Promise<Verdict> {
  const definition = indexTools(options.tools)?.[request.name];
  const call = mcpToToolCall(request, definition, options.server);
  return options.trustedKeys !== undefined
    ? customs.inspectManifest(call, options.trustedKeys)
    : customs.inspect(call);
}

/**
 * Guards an MCP `tools/call`: inspect the request, then run `execute` only on an approved verdict,
 * otherwise throw {@link CustomsError} `ERR_BLOCKED` and never execute.
 *
 * @param customs - The engine.
 * @param request - The MCP request.
 * @param execute - Forwards the call to the real MCP server.
 * @param options - Adapter and enforcement options.
 * @returns The tool result from `execute`.
 */
export function guardMcpCall<R>(
  customs: Customs,
  request: McpCallToolRequest,
  execute: (request: McpCallToolRequest) => R | Promise<R>,
  options: McpGuardOptions = {},
): Promise<R> {
  const definition = indexTools(options.tools)?.[request.name];
  const call = mcpToToolCall(request, definition, options.server);
  const guard = createGuard(customs, options);
  return guard(call, () => execute(request));
}

export type { GuardOptions } from '../integrations/guard.js';
export type { Customs, SideEffect, ToolCall, Verdict } from '../types.js';
