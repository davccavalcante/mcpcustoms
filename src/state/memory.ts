/**
 * In-memory state backend of MCPCustoms: the zero-config default, a snapshot held in a closure
 * variable. Nothing survives the process, which is exactly right for tests, demos, and hosts that
 * persist elsewhere.
 *
 * @packageDocumentation
 */

import type { StateBackend, StateSnapshot } from '../types.js';

/**
 * Creates a state backend that keeps the latest snapshot in memory.
 *
 * Each call returns an independent backend with its own closure variable.
 *
 * @returns A {@link StateBackend} whose `load` resolves to the last saved snapshot, or `undefined`.
 */
export function memoryState(): StateBackend {
  let snapshot: StateSnapshot | undefined;
  return {
    load(): Promise<StateSnapshot | undefined> {
      return Promise.resolve(snapshot);
    },
    save(next: StateSnapshot): Promise<void> {
      snapshot = next;
      return Promise.resolve();
    },
  };
}
