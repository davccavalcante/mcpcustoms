/**
 * The MCPCustoms CLI binary.
 *
 * This file is intentionally thin: it binds the real process streams, the real filesystem, and the
 * package version to the injected {@link CliIO} surface, then delegates every decision to
 * {@link runCli}. Keeping the logic in `commands.ts` (pure over `CliIO`) means the command behavior
 * is unit-tested directly, without spawning a subprocess.
 *
 * @packageDocumentation
 */

import { readFile } from 'node:fs/promises';
import type { CliIO } from './commands.js';
import { runCli } from './commands.js';

/** Reads all of standard input as UTF-8, or an empty string when stdin is an interactive TTY. */
async function readStdin(): Promise<string> {
  if (process.stdin.isTTY) {
    return '';
  }
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** Resolves the package version from the package.json shipped beside the built CLI. */
async function resolveVersion(): Promise<string> {
  try {
    const url = new URL('../../package.json', import.meta.url);
    const parsed = JSON.parse(await readFile(url, 'utf8')) as { version?: string };
    return parsed.version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

const io: CliIO = {
  write: (text: string): void => {
    process.stdout.write(text);
  },
  error: (text: string): void => {
    process.stderr.write(text);
  },
  readInput: readStdin,
  readFile: (path: string): Promise<string> => readFile(path, 'utf8'),
  version: resolveVersion,
};

process.exitCode = await runCli(process.argv.slice(2), io);
