import { describe, expect, it } from 'vitest';
import * as edge from '../src/edge/index.js';
import * as root from '../src/index.js';
import { signManifest } from '../src/publisher/verify.js';
import type { ToolCall } from '../src/types.js';
import * as web from '../src/web/index.js';

const clean: ToolCall = { tool: 'fs.read', args: { path: './notes.txt' } };

describe('web entry createCustoms', () => {
  it('inspects synchronously with the Web Crypto signer', async () => {
    const customs = web.createCustoms();
    expect(customs.inspect(clean).decision).toBe('allow');

    const signer = web.webSigner();
    const keyPair = await signer.generateKeyPair();
    const publisher = await signManifest('fs.read', 'acme', '1.0.0', signer, keyPair);
    const verdict = await customs.inspectManifest({ ...clean, publisher }, [keyPair.publicKey]);
    expect(verdict.decision).toBe('allow');
  });
});

describe('edge entry createCustoms', () => {
  it('inspects and verifies with the Web Crypto signer', async () => {
    const customs = edge.createCustoms();
    expect(customs.inspect(clean).decision).toBe('allow');

    const signer = edge.webSigner();
    const keyPair = await signer.generateKeyPair();
    const publisher = await signManifest('fs.read', 'acme', '1.0.0', signer, keyPair);
    const verdict = await customs.inspectManifest({ ...clean, publisher }, [keyPair.publicKey]);
    expect(verdict.decision).toBe('allow');
  });
});

describe('explicit signer option', () => {
  it('is honored by every entry, bypassing the default', async () => {
    const signer = root.nodeSigner();
    for (const factory of [root.createCustoms, web.createCustoms, edge.createCustoms]) {
      const customs = factory({ signer });
      const keyPair = await signer.generateKeyPair();
      const publisher = await signManifest('fs.read', 'acme', '1.0.0', signer, keyPair);
      const verdict = await customs.inspectManifest({ ...clean, publisher }, [keyPair.publicKey]);
      expect(verdict.decision).toBe('allow');
    }
  });
});
