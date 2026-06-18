import { mkdtempSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { CustomsError } from '../src/errors.js';
import { fileState, parseSnapshot } from '../src/state/file.js';
import { kvState } from '../src/state/kv.js';
import { memoryState } from '../src/state/memory.js';
import type { KvLike, StateSnapshot } from '../src/types.js';

const snapshot: StateSnapshot = { version: 1, audit: [], sequence: 0 };

const dirs: string[] = [];
function freshDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'mcpcustoms-'));
  dirs.push(dir);
  return dir;
}

afterAll(async () => {
  const { rm } = await import('node:fs/promises');
  await Promise.all(dirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('memoryState', () => {
  it('returns undefined before a save and the snapshot after', async () => {
    const backend = memoryState();
    expect(await backend.load()).toBeUndefined();
    await backend.save(snapshot);
    expect(await backend.load()).toEqual(snapshot);
  });
});

describe('fileState', () => {
  it('round-trips a snapshot atomically and returns undefined for a missing file', async () => {
    const path = join(freshDir(), 'audit.json');
    const backend = fileState({ path });
    expect(await backend.load()).toBeUndefined();
    await backend.save({ version: 1, audit: [], sequence: 3 });
    expect(await backend.load()).toEqual({ version: 1, audit: [], sequence: 3 });
  });

  it('quarantines a corrupt file and surfaces the parse error', async () => {
    const dir = freshDir();
    const path = join(dir, 'audit.json');
    writeFileSync(path, 'not json at all', 'utf8');
    const backend = fileState({ path });
    await expect(backend.load()).rejects.toThrow(CustomsError);
    const quarantined = readdirSync(dir).filter((name) => name.includes('corrupt'));
    expect(quarantined.length).toBe(1);
  });
});

describe('parseSnapshot', () => {
  it('accepts a valid snapshot', () => {
    expect(parseSnapshot(JSON.stringify(snapshot), 'test')).toEqual(snapshot);
  });

  it('rejects non-JSON, non-objects, wrong versions, and missing fields', () => {
    expect(() => parseSnapshot('{', 'test')).toThrow(CustomsError);
    expect(() => parseSnapshot('42', 'test')).toThrow(CustomsError);
    expect(() =>
      parseSnapshot(JSON.stringify({ version: 2, audit: [], sequence: 0 }), 'test'),
    ).toThrow(CustomsError);
    expect(() => parseSnapshot(JSON.stringify({ version: 1, audit: 'x' }), 'test')).toThrow(
      CustomsError,
    );
  });
});

describe('kvState', () => {
  it('persists under a key and tolerates null and undefined reads', async () => {
    const store = new Map<string, string>();
    const kv: KvLike = {
      get: (key) => store.get(key) ?? null,
      set: (key, value) => {
        store.set(key, value);
      },
    };
    const backend = kvState(kv, 'audit:key');
    expect(await backend.load()).toBeUndefined();
    await backend.save({ version: 1, audit: [], sequence: 7 });
    expect(store.has('audit:key')).toBe(true);
    expect(await backend.load()).toEqual({ version: 1, audit: [], sequence: 7 });
  });
});
