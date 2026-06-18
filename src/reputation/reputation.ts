/**
 * The reputation on-ramp for MCPCustoms.
 *
 * MCPCustoms keeps no reputation database in the core: that is a separate, opt-in product. What the
 * core offers is the {@link ReputationSource} hook, a synchronous lookup the engine consults on
 * every inspection. {@link staticReputation} is the simplest implementation: an in-memory allow and
 * deny set, matched against the tool name and the publisher id. A host can preload it from a
 * reputation-database snapshot, a config file, or a curated list, and swap in a richer source later
 * without touching call sites.
 *
 * The lookup is synchronous by design so inspection stays synchronous and deterministic; a source
 * backed by a remote database should pre-fetch into memory rather than block per call.
 *
 * @packageDocumentation
 */

import type { ReputationSource, ReputationVerdict, ToolCall } from '../types.js';

/** Entries for {@link staticReputation}: tool names or publisher ids on each list. */
export interface StaticReputationEntries {
  /** Tool names or publisher ids to mark `trusted` (an informational provenance signal). */
  readonly trusted?: readonly string[];
  /** Tool names or publisher ids to mark `flagged` (a blocking-eligible finding). */
  readonly flagged?: readonly string[];
}

/**
 * Builds a {@link ReputationSource} from in-memory allow and deny sets. A call is matched on its
 * tool name and, when present, its publisher id. The deny list wins over the allow list. Anything
 * on neither list returns `undefined` (the source abstains).
 *
 * @example
 * ```ts
 * import { createCustoms } from '@takk/mcpcustoms';
 * import { staticReputation } from '@takk/mcpcustoms';
 *
 * const customs = createCustoms({
 *   reputation: staticReputation({ trusted: ['acme'], flagged: ['evil.exec'] }),
 * });
 * ```
 *
 * @param entries - The allow and deny sets, see {@link StaticReputationEntries}.
 * @returns A synchronous reputation source.
 */
export function staticReputation(entries: StaticReputationEntries): ReputationSource {
  const trusted = new Set(entries.trusted ?? []);
  const flagged = new Set(entries.flagged ?? []);
  return {
    lookup(call: ToolCall): ReputationVerdict | undefined {
      const publisherId = call.publisher?.id;
      if (flagged.has(call.tool) || (publisherId !== undefined && flagged.has(publisherId))) {
        return {
          status: 'flagged',
          reason: 'tool or publisher is on the deny list',
          severity: 'high',
        };
      }
      if (trusted.has(call.tool) || (publisherId !== undefined && trusted.has(publisherId))) {
        return { status: 'trusted', reason: 'tool or publisher is on the allow list' };
      }
      return undefined;
    },
  };
}
