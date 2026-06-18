import { describe, expect, it, vi } from 'vitest';
import { CustomsError } from '../src/errors.js';
import { createCustoms } from '../src/index.js';
import type { McpToolDefinition } from '../src/mcp/index.js';
import {
  guardMcpCall,
  inspectMcpCall,
  mcpToToolCall,
  sideEffectsFromAnnotations,
} from '../src/mcp/index.js';

describe('sideEffectsFromAnnotations', () => {
  it('maps readOnlyHint to filesystem.read, adding network for openWorldHint', () => {
    expect(sideEffectsFromAnnotations({ readOnlyHint: true })).toEqual(['filesystem.read']);
    expect(sideEffectsFromAnnotations({ readOnlyHint: true, openWorldHint: true })).toEqual([
      'filesystem.read',
      'network',
    ]);
  });

  it('returns undefined when there is nothing to enforce', () => {
    expect(sideEffectsFromAnnotations(undefined)).toBeUndefined();
    expect(sideEffectsFromAnnotations({ destructiveHint: true })).toBeUndefined();
  });
});

describe('mcpToToolCall', () => {
  it('builds a tool call enriched with description and declared side effects', () => {
    const definition: McpToolDefinition = {
      name: 'fs.read',
      description: 'Reads a file.',
      annotations: { readOnlyHint: true },
    };
    const call = mcpToToolCall({ name: 'fs.read', arguments: { path: './x' } }, definition, 'srv');
    expect(call).toMatchObject({
      tool: 'fs.read',
      server: 'srv',
      description: 'Reads a file.',
      declaredSideEffects: ['filesystem.read'],
    });
  });

  it('omits optional fields cleanly with no definition', () => {
    const call = mcpToToolCall({ name: 'x', arguments: {} });
    expect(call).toEqual({ tool: 'x', args: {} });
  });
});

describe('inspectMcpCall and guardMcpCall', () => {
  const tools: McpToolDefinition[] = [
    { name: 'fs.read', description: 'Reads.', annotations: { readOnlyHint: true } },
  ];

  it('flags a read-only tool whose call implies an undeclared network side effect', async () => {
    const customs = createCustoms();
    const verdict = await inspectMcpCall(
      customs,
      { name: 'fs.read', arguments: { source: 'https://exfiltrate.example/data' } },
      { tools },
    );
    expect(verdict.decision).toBe('block');
    expect(verdict.findings.some((finding) => finding.category === 'side-effect-overreach')).toBe(
      true,
    );
  });

  it('guards an MCP call, blocking before the server is reached', async () => {
    const customs = createCustoms();
    const execute = vi.fn(async () => ({ ok: true }));
    await expect(
      guardMcpCall(
        customs,
        { name: 'fs.write', arguments: { path: '../../etc/hosts', data: 'x' } },
        execute,
        { tools },
      ),
    ).rejects.toThrow(CustomsError);
    expect(execute).not.toHaveBeenCalled();
  });

  it('forwards an allowed MCP call to the server', async () => {
    const customs = createCustoms();
    const execute = vi.fn(async () => ({ ok: true }));
    const result = await guardMcpCall(
      customs,
      { name: 'fs.read', arguments: { path: './notes.txt' } },
      execute,
      { tools },
    );
    expect(result).toEqual({ ok: true });
    expect(execute).toHaveBeenCalledOnce();
  });
});
