import { describe, expect, it } from 'vitest';
import { decodeBase64Url, encodeBase64Url, utf8ToBytes } from '../src/crypto/base64url.js';
import { nodeSigner, webSigner } from '../src/crypto/signing.js';
import { CustomsError } from '../src/errors.js';

describe('base64url codec', () => {
  it('round-trips byte arrays of every remainder length', () => {
    for (let length = 0; length <= 9; length += 1) {
      const bytes = new Uint8Array(length).map((_, index) => (index * 37 + 11) & 0xff);
      const encoded = encodeBase64Url(bytes);
      expect(encoded).not.toMatch(/[+/=]/);
      expect([...decodeBase64Url(encoded)]).toEqual([...bytes]);
    }
  });

  it('decodes padded input and rejects malformed input', () => {
    expect([...decodeBase64Url('TWE=')]).toEqual([...utf8ToBytes('Ma')]);
    expect(() => decodeBase64Url('A')).toThrow(CustomsError);
    expect(() => decodeBase64Url('aa*a')).toThrow(CustomsError);
  });
});

describe('nodeSigner', () => {
  it('generates a key pair and verifies its own signature', async () => {
    const signer = nodeSigner();
    expect(signer.algorithm).toBe('ed25519');
    const keyPair = await signer.generateKeyPair();
    const signature = await signer.sign('hello customs', keyPair.privateKey);
    expect(await signer.verify('hello customs', signature, keyPair.publicKey)).toBe(true);
  });

  it('rejects a tampered message and a wrong key without throwing', async () => {
    const signer = nodeSigner();
    const keyPair = await signer.generateKeyPair();
    const other = await signer.generateKeyPair();
    const signature = await signer.sign('original', keyPair.privateKey);
    expect(await signer.verify('tampered', signature, keyPair.publicKey)).toBe(false);
    expect(await signer.verify('original', signature, other.publicKey)).toBe(false);
  });
});

describe('webSigner cross-runtime interop', () => {
  it('verifies a node signature under web crypto and vice versa', async () => {
    const node = nodeSigner();
    const web = webSigner();
    const keyPair = await node.generateKeyPair();
    const nodeSignature = await node.sign('cross runtime', keyPair.privateKey);
    expect(await web.verify('cross runtime', nodeSignature, keyPair.publicKey)).toBe(true);

    const webKeyPair = await web.generateKeyPair();
    const webSignature = await web.sign('cross runtime', webKeyPair.privateKey);
    expect(await node.verify('cross runtime', webSignature, webKeyPair.publicKey)).toBe(true);
  });
});
