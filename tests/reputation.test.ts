import { describe, expect, it } from 'vitest';
import { createCustoms, staticReputation } from '../src/index.js';
import type { ToolCall } from '../src/types.js';

const clean: ToolCall = { tool: 'fs.read', args: { path: './notes.txt' } };

describe('staticReputation', () => {
  it('flags a denied tool and trusts an allowed one, by tool name', () => {
    const source = staticReputation({ trusted: ['acme.read'], flagged: ['evil.exec'] });
    expect(source.lookup({ tool: 'evil.exec', args: {} })?.status).toBe('flagged');
    expect(source.lookup({ tool: 'acme.read', args: {} })?.status).toBe('trusted');
    expect(source.lookup({ tool: 'unknown.tool', args: {} })).toBeUndefined();
  });

  it('matches on the publisher id and lets deny win over allow', () => {
    const source = staticReputation({ trusted: ['acme'], flagged: ['acme'] });
    const call: ToolCall = {
      tool: 'x',
      args: {},
      publisher: { id: 'acme', version: '1.0.0', publicKey: 'k', signature: 's' },
    };
    expect(source.lookup(call)?.status).toBe('flagged');
  });
});

describe('engine reputation integration', () => {
  it('blocks a flagged tool even when its arguments are clean', () => {
    const customs = createCustoms({ reputation: staticReputation({ flagged: ['evil.exec'] }) });
    const verdict = customs.inspect({ tool: 'evil.exec', args: { x: 1 } });
    expect(verdict.decision).toBe('block');
    expect(verdict.findings.some((finding) => finding.category === 'reputation-flagged')).toBe(
      true,
    );
  });

  it('adds an informational finding for a trusted tool without blocking a clean call', () => {
    const customs = createCustoms({ reputation: staticReputation({ trusted: ['fs.read'] }) });
    const verdict = customs.inspect(clean);
    expect(verdict.decision).toBe('allow');
    expect(verdict.findings.some((finding) => finding.category === 'reputation-trusted')).toBe(
      true,
    );
  });

  it('is a no-op when the source abstains', () => {
    const customs = createCustoms({ reputation: staticReputation({ flagged: ['other'] }) });
    expect(customs.inspect(clean).findings).toHaveLength(0);
  });

  it('honors a custom reputation source with a custom severity', () => {
    const customs = createCustoms({
      reputation: {
        lookup: () => ({
          status: 'flagged',
          reason: 'on the corporate denylist',
          severity: 'critical',
        }),
      },
    });
    const verdict = customs.inspect(clean);
    expect(verdict.decision).toBe('block');
    expect(verdict.findings[0]?.severity).toBe('critical');
    expect(verdict.riskScore).toBeGreaterThanOrEqual(90);
  });
});
