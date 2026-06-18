/**
 * Key-value state backend of MCPCustoms: one JSON string under one key in any structural
 * {@link KvLike} store, the persistence shape for edge runtimes and multi-instance hosts.
 *
 * MCPCustoms never constructs the client and never sees credentials; the host passes a ready
 * object.
 *
 * @packageDocumentation
 */

import type { KvLike, StateBackend, StateSnapshot } from '../types.js';
import { parseSnapshot } from './file.js';

/**
 * Creates a state backend persisting snapshots as one JSON string in a key-value store.
 *
 * @example
 * ```ts
 * const state = kvState({ get: (k) => redis.get(k), set: (k, v) => redis.set(k, v) });
 * ```
 *
 * Load tolerates both `null` and `undefined` from `get`. A present but unparseable value throws
 * CustomsError `'ERR_STATE_LOAD'`; a wrong-version value throws `'ERR_STATE_VERSION'`.
 *
 * @param kv - The ready client, see {@link KvLike}.
 * @param key - Storage key for the snapshot. Defaults to `mcpcustoms:state`.
 */
export function kvState(kv: KvLike, key = 'mcpcustoms:state'): StateBackend {
  return {
    async load(): Promise<StateSnapshot | undefined> {
      const raw = await kv.get(key);
      if (raw === undefined || raw === null) {
        return undefined;
      }
      return parseSnapshot(raw, `kv key "${key}"`);
    },
    async save(snapshot: StateSnapshot): Promise<void> {
      await kv.set(key, JSON.stringify(snapshot));
    },
  };
}
