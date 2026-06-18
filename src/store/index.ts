/**
 * `@takk/mcpcustoms/store`: persistence backends for the audit trail.
 *
 * The engine keeps its hash-chained audit trail in memory by default. To make the trail survive a
 * restart, or to share it across instances, pass one of these backends as `options.state`. All
 * three implement the same {@link StateBackend} contract (an async load and save over one
 * {@link StateSnapshot}), so swapping them is a one-line change.
 *
 * - {@link memoryState}: in-process, non-durable. The default. Universal.
 * - {@link fileState}: one JSON file, atomic tmp-and-rename writes, corrupt-file quarantine.
 *   Node only (loads `node:fs` lazily).
 * - {@link kvState}: one JSON string under one key in any structural key-value store (Redis,
 *   Upstash, Cloudflare KV). For edge runtimes and multi-instance hosts.
 *
 * @example Durable file-backed trail on a server.
 * ```ts
 * import { createCustoms } from '@takk/mcpcustoms';
 * import { fileState } from '@takk/mcpcustoms/store';
 *
 * const customs = createCustoms({ state: fileState({ path: './customs-audit.json' }) });
 * await customs.flush(); // restore the prior trail before the first inspection
 * ```
 *
 * @packageDocumentation
 */

export { fileState, parseSnapshot } from '../state/file.js';
export { kvState } from '../state/kv.js';
export { memoryState } from '../state/memory.js';
export type { KvLike, StateBackend, StateSnapshot } from '../types.js';
