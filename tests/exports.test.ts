import { describe, expect, it } from 'vitest';
import * as edge from '../src/edge/index.js';
import * as root from '../src/index.js';
import * as integrations from '../src/integrations/index.js';
import * as mcp from '../src/mcp/index.js';
import * as publisher from '../src/publisher/index.js';
import * as store from '../src/store/index.js';
import * as vercel from '../src/vercel/index.js';
import * as web from '../src/web/index.js';

describe('root entry', () => {
  it('exports the engine factory, error, detectors, policy, signers, and state backends', () => {
    expect(typeof root.createCustoms).toBe('function');
    expect(typeof root.CustomsError).toBe('function');
    expect(root.DEFAULT_DETECTORS).toHaveLength(7);
    expect(typeof root.DEFAULT_POLICY).toBe('object');
    expect(typeof root.STRICT_POLICY).toBe('object');
    expect(typeof root.nodeSigner).toBe('function');
    expect(typeof root.webSigner).toBe('function');
    expect(typeof root.memoryState).toBe('function');
    expect(typeof root.fileState).toBe('function');
    expect(typeof root.kvState).toBe('function');
    expect(typeof root.verifyAuditChain).toBe('function');
    expect(typeof root.signManifest).toBe('function');
    expect(root.GENESIS_HASH).toBe('0000000000000000');
    expect(root.SEVERITY_RANK.critical).toBe(4);
  });

  it('exports the council-hardening surface: normalization and reputation', () => {
    expect(typeof root.normalizeVariants).toBe('function');
    expect(typeof root.staticReputation).toBe('function');
    // The hook composes: a flagged tool blocks even with clean arguments.
    const customs = root.createCustoms({
      reputation: root.staticReputation({ flagged: ['evil'] }),
    });
    expect(customs.inspect({ tool: 'evil', args: {} }).decision).toBe('block');
  });
});

describe('web and edge entries', () => {
  it('expose createCustoms and webSigner but not the Node-only backends', () => {
    expect(typeof web.createCustoms).toBe('function');
    expect(typeof web.webSigner).toBe('function');
    expect('fileState' in web).toBe(false);
    expect('nodeSigner' in web).toBe(false);

    expect(typeof edge.createCustoms).toBe('function');
    expect(typeof edge.kvState).toBe('function');
    expect('fileState' in edge).toBe(false);
    expect('nodeSigner' in edge).toBe(false);
  });

  it('expose the normalization and reputation surface on web and edge', () => {
    expect(typeof web.normalizeVariants).toBe('function');
    expect(typeof web.staticReputation).toBe('function');
    expect(typeof edge.normalizeVariants).toBe('function');
    expect(typeof edge.staticReputation).toBe('function');
  });
});

describe('adapter entries', () => {
  it('export their guards and helpers', () => {
    expect(typeof integrations.createGuard).toBe('function');
    expect(typeof integrations.guardTool).toBe('function');
    expect(typeof integrations.enforceVerdict).toBe('function');
    expect(typeof vercel.guardVercelTools).toBe('function');
    expect(typeof mcp.guardMcpCall).toBe('function');
    expect(typeof mcp.sideEffectsFromAnnotations).toBe('function');
    expect(typeof publisher.generatePublisherKeyPair).toBe('function');
    expect(typeof publisher.signManifest).toBe('function');
    expect(typeof store.memoryState).toBe('function');
    expect(typeof store.fileState).toBe('function');
  });
});
