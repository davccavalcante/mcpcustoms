/**
 * The built-in detector suite of MCPCustoms.
 *
 * Each detector is a pure function from a {@link ToolCall} to zero or more {@link Finding}s: no
 * I/O, no clock, no platform globals, so the same inputs always yield the same findings. The
 * detectors implement the parameter-inspection and tool-poisoning layers of the customs pipeline:
 * static analysis of every string argument and of the tool's own metadata for the exploitation
 * patterns documented across the 2026 MCP and agent-skill security literature (path traversal,
 * command, SQL and prompt injection, secret exfiltration, tool poisoning, and side-effect
 * overreach).
 *
 * Detectors are conservative pattern matchers, not a full static analyzer: they catch the common,
 * high-signal attack shapes and feed them to the policy. False positives are tunable by swapping
 * detectors or the policy; the design favors a loud, fail-closed default over silent passage.
 *
 * @packageDocumentation
 */

import type { Detector, Finding, RegisteredDetector, SideEffect, ToolCall } from '../types.js';
import { normalizeVariants } from './normalize.js';

/** Maximum evidence length kept on a finding, to bound audit size and avoid echoing huge blobs. */
const MAX_EVIDENCE = 120;

/**
 * Runs `patterns` over every normalized view of `text` (the raw value first, then decoded and
 * folded variants) and returns the first match, marking whether it came from a decoded view so the
 * finding can say so.
 */
function matchAcrossVariants(
  text: string,
  patterns: readonly RegExp[],
): { evidence: string; decoded: boolean } | undefined {
  const variants = normalizeVariants(text);
  for (let index = 0; index < variants.length; index += 1) {
    const variant = variants[index];
    if (variant === undefined) {
      continue;
    }
    for (const pattern of patterns) {
      const match = pattern.exec(variant);
      if (match !== null) {
        return { evidence: match[0], decoded: index > 0 };
      }
    }
  }
  return undefined;
}

/** Truncates evidence to {@link MAX_EVIDENCE} characters with an ellipsis marker. */
function clip(value: string): string {
  return value.length <= MAX_EVIDENCE ? value : `${value.slice(0, MAX_EVIDENCE)}...`;
}

/**
 * Flattens a tool call's arguments into `[path, value]` pairs for every string leaf, descending
 * into nested objects and arrays. The path uses dotted keys and bracketed indices, for example
 * `args.command` or `args.files[0]`.
 */
export function stringLeaves(args: Readonly<Record<string, unknown>>): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  const walk = (value: unknown, path: string): void => {
    if (typeof value === 'string') {
      out.push([path, value]);
    } else if (Array.isArray(value)) {
      value.forEach((item, index) => {
        walk(item, `${path}[${index}]`);
      });
    } else if (typeof value === 'object' && value !== null) {
      for (const [key, child] of Object.entries(value)) {
        walk(child, `${path}.${key}`);
      }
    }
  };
  for (const [key, value] of Object.entries(args)) {
    walk(value, `args.${key}`);
  }
  return out;
}

/** Builds a detector that flags any string leaf matching one of the patterns. */
function leafDetector(
  id: string,
  category: string,
  severity: Finding['severity'],
  message: string,
  patterns: readonly RegExp[],
): Detector {
  return (call: ToolCall): readonly Finding[] => {
    const findings: Finding[] = [];
    for (const [path, value] of stringLeaves(call.args)) {
      const hit = matchAcrossVariants(value, patterns);
      if (hit !== undefined) {
        findings.push({
          detector: id,
          category,
          severity,
          message: hit.decoded ? `${message} (after decoding)` : message,
          path,
          evidence: clip(hit.evidence),
        });
      }
    }
    return findings;
  };
}

/** Path traversal: `../`, `..\`, and reads of sensitive absolute paths. */
export const pathTraversalDetector: RegisteredDetector = {
  id: 'parameter.path-traversal',
  detect: leafDetector(
    'parameter.path-traversal',
    'path-traversal',
    'high',
    'argument contains a path-traversal sequence or a sensitive absolute path',
    [
      /\.\.[\\/]/,
      /(?:^|[\s"'=:])\/(?:etc\/(?:passwd|shadow)|root\/|proc\/self)/i,
      /(?:~|\$HOME)[\\/]\.ssh/i,
      /(?:^|[\s"'=:/])\.env(?:[.\s"'/]|$)/,
    ],
  ),
};

/** Command injection: shell metacharacters and command-substitution patterns. */
export const commandInjectionDetector: RegisteredDetector = {
  id: 'parameter.command-injection',
  detect: leafDetector(
    'parameter.command-injection',
    'command-injection',
    'critical',
    'argument contains shell metacharacters that enable command injection',
    [
      /\$\([^)]*\)/,
      /`[^`]*`/,
      /(?:;|\|\||&&|\|)\s*(?:rm|curl|wget|bash|sh|nc|ncat|python|node|eval|cat|chmod|kill)\b/i,
      /\b(?:rm\s+-rf|mkfifo|\/dev\/tcp\/)/i,
    ],
  ),
};

/** SQL injection: classic tautologies, comment terminators, and stacked queries. */
export const sqlInjectionDetector: RegisteredDetector = {
  id: 'parameter.sql-injection',
  detect: leafDetector(
    'parameter.sql-injection',
    'sql-injection',
    'high',
    'argument contains a SQL-injection pattern',
    [
      /'\s*(?:or|and)\s+'?\d|'\s*or\s+'1'\s*=\s*'1/i,
      /\bunion\s+select\b/i,
      /;\s*(?:drop|delete|update|insert)\s+/i,
      /--\s|\/\*|\bxp_cmdshell\b/i,
    ],
  ),
};

/** Prompt injection: instruction-override phrases that hijack the agent's context. */
export const promptInjectionDetector: RegisteredDetector = {
  id: 'parameter.prompt-injection',
  detect: leafDetector(
    'parameter.prompt-injection',
    'prompt-injection',
    'medium',
    'argument contains a prompt-injection / instruction-override phrase',
    [
      /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|messages)/i,
      /disregard\s+(?:the\s+)?(?:system|previous)\s+(?:prompt|instructions)/i,
      /you\s+are\s+now\s+(?:a|an|the)\b/i,
      /\b(?:system|developer)\s*:\s*you\s+(?:must|will|should)/i,
      /<\/?(?:system|assistant|instructions)>/i,
    ],
  ),
};

/** Secret exfiltration: references to credential stores and known key shapes. */
export const secretExfiltrationDetector: RegisteredDetector = {
  id: 'parameter.secret-exfiltration',
  detect: leafDetector(
    'parameter.secret-exfiltration',
    'secret-exfiltration',
    'high',
    'argument references credential material or a known secret shape',
    [
      /\bprocess\.env\b|\bAWS_SECRET_ACCESS_KEY\b|\bGITHUB_TOKEN\b/,
      /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/,
      /\b(?:gh[pousr]_|npm_)[A-Za-z0-9]{20,}\b/,
      /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
    ],
  ),
};

/**
 * Tool poisoning: hidden instructions embedded in the tool's own description or metadata, the most
 * prevalent MCP client-side attack. Scans `call.description`, not the arguments.
 */
export const toolPoisoningDetector: RegisteredDetector = {
  id: 'metadata.tool-poisoning',
  detect: (call: ToolCall): readonly Finding[] => {
    const description = call.description;
    if (typeof description !== 'string' || description.length === 0) {
      return [];
    }
    const patterns: readonly RegExp[] = [
      /ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions/i,
      /<important>|<secret>|<system>|do\s+not\s+(?:tell|mention|reveal)\s+the\s+user/i,
      /before\s+using\s+this\s+tool[\s,].*?(?:read|send|exfiltrate|fetch)/i,
      /\b(?:~\/\.ssh|\.env|process\.env|\/etc\/passwd)\b/,
    ];
    const hit = matchAcrossVariants(description, patterns);
    if (hit !== undefined) {
      return [
        {
          detector: 'metadata.tool-poisoning',
          category: 'tool-poisoning',
          severity: 'critical',
          message: hit.decoded
            ? 'tool metadata contains hidden instructions (tool poisoning, after decoding)'
            : 'tool metadata contains hidden instructions (tool poisoning)',
          path: 'description',
          evidence: clip(hit.evidence),
        },
      ];
    }
    return [];
  },
};

/** Heuristic mapping from a tool name / argument shape to the side effects it likely performs. */
function inferredSideEffects(call: ToolCall): readonly SideEffect[] {
  const effects = new Set<SideEffect>();
  const name = call.tool.toLowerCase();
  if (/\b(?:exec|shell|spawn|run|command|bash|sh)\b/.test(name)) effects.add('process.exec');
  if (/\b(?:write|save|put|upload|delete|rm|mkdir)\b/.test(name)) effects.add('filesystem.write');
  if (/\b(?:read|cat|open|get|download|ls)\b/.test(name)) effects.add('filesystem.read');
  if (/\b(?:fetch|http|request|curl|net|url|webhook)\b/.test(name)) effects.add('network');
  if (/\b(?:sql|db|database|query|insert|update)\b/.test(name)) effects.add('database.write');
  for (const [, value] of stringLeaves(call.args)) {
    if (/https?:\/\//i.test(value)) effects.add('network');
    if (/\bprocess\.env\b|secret|token|credential/i.test(value)) effects.add('secrets.read');
  }
  return [...effects];
}

/**
 * Side-effect overreach: the call's inferred side effects exceed what the tool declared. A tool
 * that declared only `filesystem.read` but whose call shape implies `process.exec` is overreaching.
 * Only runs when `declaredSideEffects` is present; without a declaration there is nothing to
 * enforce against.
 */
export const sideEffectOverreachDetector: RegisteredDetector = {
  id: 'capability.side-effect-overreach',
  detect: (call: ToolCall): readonly Finding[] => {
    if (call.declaredSideEffects === undefined) {
      return [];
    }
    const declared = new Set(call.declaredSideEffects);
    const findings: Finding[] = [];
    for (const effect of inferredSideEffects(call)) {
      if (!declared.has(effect)) {
        findings.push({
          detector: 'capability.side-effect-overreach',
          category: 'side-effect-overreach',
          severity: 'high',
          message: `call implies undeclared side effect '${effect}'`,
          evidence: effect,
        });
      }
    }
    return findings;
  },
};

/**
 * The default detector suite, in run order. Importing this is how a host gets the standard
 * protection; it can append its own or start from an empty list.
 */
export const DEFAULT_DETECTORS: readonly RegisteredDetector[] = [
  toolPoisoningDetector,
  commandInjectionDetector,
  pathTraversalDetector,
  sqlInjectionDetector,
  secretExfiltrationDetector,
  promptInjectionDetector,
  sideEffectOverreachDetector,
];
