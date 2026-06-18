/**
 * Command implementations of the MCPCustoms CLI.
 *
 * The CLI is a thin, deterministic shell over the library: it parses argv, builds a tool call from
 * JSON, runs the engine, and prints the verdict. All I/O is injected through {@link CliIO}, so every
 * command is unit-testable without spawning a process, reading the real filesystem, or touching the
 * real clock. The bin entry (`cli/index.ts`) is the only place that binds the real streams.
 *
 * Exit codes follow the verdict so the CLI composes in a shell pipeline: an allowed call exits 0, a
 * blocked call exits 1, an escalated (ask) call exits 2, and a usage or input error exits 64
 * (the BSD `EX_USAGE` convention).
 *
 * @packageDocumentation
 */

import { CustomsError } from '../errors.js';
import { createCustoms, nodeSigner, signManifest } from '../index.js';
import { DEFAULT_POLICY, STRICT_POLICY } from '../policy/policy.js';
import type { Policy, ToolCall, Verdict } from '../types.js';
import type { ParsedArgs } from './args.js';
import { parseArgs, readString } from './args.js';

/** Exit codes, named so the intent is explicit at each return site. */
export const EXIT = {
  /** Allowed: the call passed inspection. */
  allow: 0,
  /** Blocked: the call was refused. */
  block: 1,
  /** Ask: the call needs human approval. */
  ask: 2,
  /** Usage or input error: bad flags, malformed JSON, missing input. */
  usage: 64,
} as const;

/** Injected I/O, so commands never reach for a global stream or the filesystem directly. */
export interface CliIO {
  /** Writes machine-readable output to standard output. */
  write(text: string): void;
  /** Writes human-readable notes and errors to standard error. */
  error(text: string): void;
  /** Reads all of standard input as text. */
  readInput(): Promise<string>;
  /** Reads a UTF-8 file by path. */
  readFile(path: string): Promise<string>;
  /** Resolves the CLI version string. */
  version(): Promise<string>;
}

const USAGE = `mcpcustoms, the customs checkpoint for Massive Intelligence (IM) tool calls.

Usage:
  mcpcustoms <command> [options]

Commands:
  inspect    Inspect a tool call and print its verdict (allow, block, or ask).
  verify     Inspect a tool call and verify its publisher signature against trusted keys.
  keygen     Generate an Ed25519 publisher key pair.
  sign       Sign a tool manifest, producing a publisher claim.
  help       Print this help.
  version    Print the CLI version.

inspect options:
  --file <path>        Read the tool call JSON from a file.
  --json <text>        Read the tool call JSON inline. Defaults to standard input.
  --policy <name>      Decision policy: 'default' (fail-closed) or 'strict'. Default: default.
  --trusted <keys>     Comma-separated trusted publisher public keys; verifies the signature too.
  --quiet              Print only the decision word, not the full verdict JSON.

verify options:
  --file <path>        Read the tool call JSON (with a publisher claim) from a file.
  --json <text>        Read the tool call JSON inline. Defaults to standard input.
  --trusted <keys>     Comma-separated trusted publisher public keys. Required.
  --policy <name>      Decision policy: 'default' or 'strict'. Default: default.
  --quiet              Print only the decision word.

keygen options:
  --public-only        Print only the public key.

sign options:
  --tool <name>            Tool name. Required.
  --publisher <id>         Publisher id. Required.
  --tool-version <semver>  Tool version the signature is bound to. Required.
  --public <key>           Publisher public key (base64url). Required.
  --private <key>          Publisher private key (base64url). Required.

Exit codes: 0 allow, 1 block, 2 ask, 64 usage or input error.`;

/** Resolves the policy named by `--policy`, or the default. Returns undefined for an unknown name. */
function resolvePolicy(name: string | undefined): Policy | undefined {
  if (name === undefined || name === 'default') {
    return DEFAULT_POLICY;
  }
  if (name === 'strict') {
    return STRICT_POLICY;
  }
  return undefined;
}

/** Reads the tool call source from `--file`, `--json`, or standard input. */
async function readCallSource(args: ParsedArgs, io: CliIO): Promise<string> {
  const file = readString(args, 'file');
  if (file !== undefined) {
    return io.readFile(file);
  }
  const inline = readString(args, 'json');
  if (inline !== undefined) {
    return inline;
  }
  return io.readInput();
}

/** Parses the tool call JSON, raising a usage error on malformed input. */
function parseToolCall(text: string): ToolCall {
  const trimmed = text.trim();
  if (trimmed === '') {
    throw CustomsError.invalid(
      'no tool call provided; pass --file, --json, or pipe JSON on stdin.',
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (error: unknown) {
    const detail = error instanceof Error ? error.message : String(error);
    throw CustomsError.invalid(`tool call is not valid JSON: ${detail}`);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw CustomsError.invalid('tool call JSON must be an object.');
  }
  return parsed as ToolCall;
}

/** Maps a decision to its exit code. */
function exitForVerdict(verdict: Verdict): number {
  if (verdict.decision === 'block') {
    return EXIT.block;
  }
  if (verdict.decision === 'ask') {
    return EXIT.ask;
  }
  return EXIT.allow;
}

/** Prints a verdict, full JSON by default or just the decision word under `--quiet`. */
function printVerdict(verdict: Verdict, args: ParsedArgs, io: CliIO): void {
  if (args.flags.quiet !== undefined) {
    io.write(`${verdict.decision}\n`);
    return;
  }
  io.write(`${JSON.stringify(verdict, null, 2)}\n`);
  io.error(
    `decision: ${verdict.decision}, risk ${verdict.riskScore}, findings ${verdict.findings.length}\n`,
  );
}

/** Splits the comma-separated `--trusted` flag into a list of keys, dropping empty entries. */
function readTrustedKeys(args: ParsedArgs): readonly string[] | undefined {
  const raw = readString(args, 'trusted');
  if (raw === undefined) {
    return undefined;
  }
  const keys = raw
    .split(',')
    .map((key) => key.trim())
    .filter((key) => key.length > 0);
  return keys.length > 0 ? keys : undefined;
}

/** `inspect`: inspect a tool call, optionally verifying its publisher, and print the verdict. */
async function commandInspect(args: ParsedArgs, io: CliIO): Promise<number> {
  const policy = resolvePolicy(readString(args, 'policy'));
  if (policy === undefined) {
    io.error(
      `unknown policy '${String(readString(args, 'policy'))}', expected 'default' or 'strict'.\n`,
    );
    return EXIT.usage;
  }
  const call = parseToolCall(await readCallSource(args, io));
  const customs = createCustoms({ policy });
  const trusted = readTrustedKeys(args);
  const verdict =
    trusted !== undefined ? await customs.inspectManifest(call, trusted) : customs.inspect(call);
  printVerdict(verdict, args, io);
  return exitForVerdict(verdict);
}

/** `verify`: like inspect, but trusted keys are required and the publisher signature is verified. */
async function commandVerify(args: ParsedArgs, io: CliIO): Promise<number> {
  const trusted = readTrustedKeys(args);
  if (trusted === undefined) {
    io.error('verify requires --trusted <keys> (comma-separated publisher public keys).\n');
    return EXIT.usage;
  }
  const policy = resolvePolicy(readString(args, 'policy'));
  if (policy === undefined) {
    io.error(
      `unknown policy '${String(readString(args, 'policy'))}', expected 'default' or 'strict'.\n`,
    );
    return EXIT.usage;
  }
  const call = parseToolCall(await readCallSource(args, io));
  const customs = createCustoms({ policy });
  const verdict = await customs.inspectManifest(call, trusted);
  printVerdict(verdict, args, io);
  return exitForVerdict(verdict);
}

/** `keygen`: generate and print an Ed25519 publisher key pair. */
async function commandKeygen(args: ParsedArgs, io: CliIO): Promise<number> {
  const keyPair = await nodeSigner().generateKeyPair();
  if (args.flags['public-only'] !== undefined) {
    io.write(`${keyPair.publicKey}\n`);
    return EXIT.allow;
  }
  io.write(`${JSON.stringify(keyPair, null, 2)}\n`);
  io.error('store the privateKey as a secret; publish the publicKey to verifiers.\n');
  return EXIT.allow;
}

/** `sign`: sign a tool manifest and print the resulting publisher claim. */
async function commandSign(args: ParsedArgs, io: CliIO): Promise<number> {
  const tool = readString(args, 'tool');
  const publisher = readString(args, 'publisher');
  const toolVersion = readString(args, 'tool-version');
  const publicKey = readString(args, 'public');
  const privateKey = readString(args, 'private');
  if (
    tool === undefined ||
    publisher === undefined ||
    toolVersion === undefined ||
    publicKey === undefined ||
    privateKey === undefined
  ) {
    io.error('sign requires --tool, --publisher, --tool-version, --public, and --private.\n');
    return EXIT.usage;
  }
  const claim = await signManifest(tool, publisher, toolVersion, nodeSigner(), {
    publicKey,
    privateKey,
  });
  io.write(`${JSON.stringify(claim, null, 2)}\n`);
  return EXIT.allow;
}

/**
 * Runs the CLI: dispatches on the first positional command and returns the process exit code. Never
 * throws for an expected error (bad input, unknown command); those are reported to standard error
 * and mapped to {@link EXIT.usage}. Unexpected errors propagate to the caller.
 *
 * @param argv - Arguments after the program name, typically `process.argv.slice(2)`.
 * @param io - The injected I/O surface.
 * @returns The process exit code.
 */
export async function runCli(argv: readonly string[], io: CliIO): Promise<number> {
  const [command, ...rest] = argv;
  const args = parseArgs(rest);

  if (command === undefined || command === 'help' || args.flags.help !== undefined) {
    io.write(`${USAGE}\n`);
    return command === undefined ? EXIT.usage : EXIT.allow;
  }
  if (command === 'version' || args.flags.version !== undefined) {
    io.write(`${await io.version()}\n`);
    return EXIT.allow;
  }

  try {
    switch (command) {
      case 'inspect':
        return await commandInspect(args, io);
      case 'verify':
        return await commandVerify(args, io);
      case 'keygen':
        return await commandKeygen(args, io);
      case 'sign':
        return await commandSign(args, io);
      default:
        io.error(`unknown command '${command}'. Run 'mcpcustoms help' for usage.\n`);
        return EXIT.usage;
    }
  } catch (error: unknown) {
    if (error instanceof CustomsError) {
      io.error(`error [${error.code}]: ${error.message}\n`);
      return EXIT.usage;
    }
    throw error;
  }
}
