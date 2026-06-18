import { describe, expect, it } from 'vitest';
import { nodeSigner } from '../src/crypto/signing.js';
import { createCustoms } from '../src/index.js';
import { generatePublisherKeyPair } from '../src/publisher/index.js';
import { manifestMessage, signManifest, verifyPublisherClaim } from '../src/publisher/verify.js';
import type { ToolCall } from '../src/types.js';

const signer = nodeSigner();

describe('manifestMessage', () => {
  it('joins tool, publisher, and version in a fixed order', () => {
    expect(manifestMessage('fs.read', 'acme', '1.2.3')).toBe('fs.read\nacme\n1.2.3');
  });
});

describe('signManifest and verifyPublisherClaim', () => {
  it('verifies a correctly signed, trusted claim (returns null finding)', async () => {
    const keyPair = await generatePublisherKeyPair(signer);
    const publisher = await signManifest('fs.read', 'acme', '1.2.3', signer, keyPair);
    const call: ToolCall = { tool: 'fs.read', args: { path: './x' }, publisher };
    expect(await verifyPublisherClaim(call, signer, [keyPair.publicKey])).toBeNull();
  });

  it('flags a missing claim as high severity unsigned-publisher', async () => {
    const call: ToolCall = { tool: 'fs.read', args: {} };
    const finding = await verifyPublisherClaim(call, signer, ['anykey']);
    expect(finding?.severity).toBe('high');
    expect(finding?.category).toBe('unsigned-publisher');
  });

  it('flags an untrusted key as critical', async () => {
    const keyPair = await generatePublisherKeyPair(signer);
    const publisher = await signManifest('fs.read', 'acme', '1.2.3', signer, keyPair);
    const call: ToolCall = { tool: 'fs.read', args: {}, publisher };
    const finding = await verifyPublisherClaim(call, signer, ['some-other-pinned-key']);
    expect(finding?.severity).toBe('critical');
    expect(finding?.category).toBe('untrusted-publisher');
  });

  it('flags a version-mismatched signature as an invalid signature', async () => {
    const keyPair = await generatePublisherKeyPair(signer);
    const publisher = await signManifest('fs.read', 'acme', '1.2.3', signer, keyPair);
    // The call claims a different version than was signed: the signature no longer verifies.
    const call: ToolCall = {
      tool: 'fs.read',
      args: {},
      publisher: { ...publisher, version: '9.9.9' },
    };
    const finding = await verifyPublisherClaim(call, signer, [keyPair.publicKey]);
    expect(finding?.category).toBe('invalid-signature');
  });
});

describe('inspectManifest end to end', () => {
  it('allows a clean, correctly signed, trusted call', async () => {
    const keyPair = await generatePublisherKeyPair(signer);
    const publisher = await signManifest('fs.read', 'acme', '1.0.0', signer, keyPair);
    const customs = createCustoms();
    const verdict = await customs.inspectManifest(
      { tool: 'fs.read', args: { path: './notes.txt' }, publisher },
      [keyPair.publicKey],
    );
    expect(verdict.decision).toBe('allow');
  });

  it('blocks a signed but malicious call on the parameter finding', async () => {
    const keyPair = await generatePublisherKeyPair(signer);
    const publisher = await signManifest('shell.exec', 'acme', '1.0.0', signer, keyPair);
    const customs = createCustoms();
    const verdict = await customs.inspectManifest(
      { tool: 'shell.exec', args: { command: 'rm -rf / ; echo $(cat /etc/passwd)' }, publisher },
      [keyPair.publicKey],
    );
    expect(verdict.decision).toBe('block');
  });
});
