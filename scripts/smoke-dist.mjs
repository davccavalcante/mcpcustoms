/**
 * Distribution smoke test for @takk/mcpcustoms.
 *
 * Exercises the BUILT artifacts in dist/ exactly as a consumer would: the ESM and CJS core, the
 * publisher trust layer, every secondary entry, and the compiled CLI run as a single Node process
 * (never through a tsx wrapper, so exit codes are the CLI's own). Any failure throws and exits
 * non-zero, so it gates publishing. Run after `pnpm build`.
 */

import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);

/** Asserts a condition, throwing a labeled error on failure. */
function assert(condition, label) {
  if (!condition) {
    throw new Error(`smoke assertion failed: ${label}`);
  }
}

const checks = [];
function check(label, fn) {
  checks.push({ label, fn });
}

check('ESM core blocks a dangerous call and allows a clean one', async () => {
  const { createCustoms } = await import('../dist/index.js');
  const customs = createCustoms();
  assert(customs.inspect({ tool: 'fs.read', args: { path: './notes.txt' } }).decision === 'allow', 'clean allow');
  const blocked = customs.inspect({ tool: 'shell.exec', args: { command: 'rm -rf / ; echo $(id)' } });
  assert(blocked.decision === 'block', 'dangerous block');
  assert(customs.verifyAuditChain() === true, 'audit chain intact');
});

check('CJS core loads and inspects', () => {
  const cjs = require('../dist/index.cjs');
  assert(typeof cjs.createCustoms === 'function', 'cjs createCustoms');
  const customs = cjs.createCustoms();
  assert(customs.inspect({ tool: 'fs.read', args: {} }).decision === 'allow', 'cjs inspect');
});

check('publisher sign and verify round-trips through inspectManifest', async () => {
  const { createCustoms, nodeSigner, signManifest } = await import('../dist/index.js');
  const signer = nodeSigner();
  const keyPair = await signer.generateKeyPair();
  const publisher = await signManifest('fs.read', 'acme', '1.0.0', signer, keyPair);
  const customs = createCustoms();
  const verdict = await customs.inspectManifest(
    { tool: 'fs.read', args: { path: './notes.txt' }, publisher },
    [keyPair.publicKey],
  );
  assert(verdict.decision === 'allow', 'signed trusted allow');
});

check('every secondary entry loads', async () => {
  const entries = ['publisher', 'vercel', 'mcp', 'integrations', 'store', 'web', 'edge'];
  for (const entry of entries) {
    const module = await import(`../dist/${entry}/index.js`);
    assert(Object.keys(module).length > 0, `${entry} has exports`);
  }
  const { createCustoms: createWeb } = await import('../dist/web/index.js');
  assert(createWeb().inspect({ tool: 'x', args: {} }).decision === 'allow', 'web inspect');
});

check('compiled CLI runs as a single node process with correct exit codes', () => {
  const cliPath = fileURLToPath(new URL('../dist/cli/index.js', import.meta.url));
  const version = spawnSync('node', [cliPath, 'version'], { encoding: 'utf8' });
  assert(version.status === 0, 'cli version exit 0');
  assert(version.stdout.trim().length > 0, 'cli version prints');

  const allow = spawnSync('node', [cliPath, 'inspect', '--json', '{"tool":"fs.read","args":{"path":"./a"}}'], {
    encoding: 'utf8',
  });
  assert(allow.status === 0, 'cli allow exit 0');

  const block = spawnSync(
    'node',
    [cliPath, 'inspect', '--json', '{"tool":"shell.exec","args":{"command":"a; rm -rf /"}}'],
    { encoding: 'utf8' },
  );
  assert(block.status === 1, 'cli block exit 1');
});

let failures = 0;
for (const { label, fn } of checks) {
  try {
    await fn();
    process.stdout.write(`ok   ${label}\n`);
  } catch (error) {
    failures += 1;
    process.stdout.write(`FAIL ${label}: ${error instanceof Error ? error.message : String(error)}\n`);
  }
}

if (failures > 0) {
  process.stdout.write(`\n${failures} smoke check(s) failed.\n`);
  process.exit(1);
}
process.stdout.write(`\nall ${checks.length} smoke checks passed.\n`);
