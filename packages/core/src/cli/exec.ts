import * as fs from 'node:fs';
import * as path from 'node:path';
import { HostAbortedError, type NanocellConfigFile, type RequestedTier } from '../index.js';
import type { ParsedCli } from './args.js';
import {
  ensureJspiIfNeeded,
  isBrokenPipeError,
  openPersistedSandbox,
  readAllStdin,
  writeStreamChunk,
} from './helpers.js';

function inferFileExecutionHints(filePath: string): {
  tier?: RequestedTier;
  jsLanguage?: 'ts' | 'js';
  filename: string;
} {
  const ext = path.extname(filePath).toLowerCase();
  const filename = path.basename(filePath);
  if (ext === '.ts' || ext === '.mts' || ext === '.cts') {
    return { tier: 'l1', jsLanguage: 'ts', filename };
  }
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') {
    return { tier: 'l1', jsLanguage: 'js', filename };
  }
  if (ext === '.py') {
    return { tier: 'py', filename };
  }
  return { filename };
}

export async function handleExecSubcommand(
  parsed: ParsedCli,
  sandboxName: string,
  config?: NanocellConfigFile
): Promise<void> {
  if (parsed.file && parsed.payload) {
    throw new Error('Cannot specify both -f/--file and an inline <script> argument');
  }

  let effectiveTier = parsed.tierExplicit ? parsed.tier : (config?.tier ?? parsed.tier);
  const effectiveCwd = parsed.cwd ?? config?.workDir;
  const effectiveTimeoutMs = parsed.timeoutMs ?? config?.timeoutMs;
  const effectiveMemMiB = parsed.memMiB ?? config?.memMiB;
  const effectiveNoL3 = parsed.noL3 || config?.l3?.enabled === false;
  const effectiveL3Backend = parsed.l3Backend ?? config?.l3?.backend;
  let jsLanguage: 'ts' | 'js' | undefined;
  let scriptFilename: string | undefined;
  let resolvedFilePath: string | undefined;

  if (parsed.file) {
    resolvedFilePath = path.resolve(parsed.file);
    if (!fs.existsSync(resolvedFilePath)) {
      throw new Error(`Script file does not exist: ${resolvedFilePath}`);
    }
    if (!fs.statSync(resolvedFilePath).isFile()) {
      throw new Error(`Script path is not a regular file: ${resolvedFilePath}`);
    }
    const hints = inferFileExecutionHints(resolvedFilePath);
    scriptFilename = hints.filename;
    jsLanguage = hints.jsLanguage;
    if (!parsed.tierExplicit && hints.tier) {
      effectiveTier = hints.tier;
    }
  }

  // Re-exec with JSPI (if needed for L3) BEFORE reading process.stdin so piped stdin is preserved!
  ensureJspiIfNeeded({
    ...parsed,
    tier: effectiveTier,
    noL3: effectiveNoL3,
    l3Backend: effectiveL3Backend,
  });

  const stdinIsPiped = !process.stdin.isTTY;
  let script = resolvedFilePath ? fs.readFileSync(resolvedFilePath, 'utf8') : parsed.payload;
  let stdinData: Buffer | undefined;

  if (!resolvedFilePath && (!script || script === '-')) {
    if (!stdinIsPiped) {
      console.error(
        'Missing <script> argument for `nanocell exec` (pass -f <file> or pipe a script via stdin)'
      );
      process.exit(2);
    }
    const rawScript = await readAllStdin();
    script = rawScript.toString('utf8');
    if (!script.trim()) {
      return;
    }
  } else if (stdinIsPiped) {
    const buf = await readAllStdin();
    if (buf.byteLength > 0) {
      stdinData = buf;
    }
  }

  const { cell } = openPersistedSandbox(sandboxName, {
    noL3: effectiveNoL3,
    memMiB: effectiveMemMiB,
    l3Backend: effectiveL3Backend,
    config,
  });

  const ac = new AbortController();
  let stdoutBroken = false;
  let streamedStdout = false;
  let streamedStderr = false;

  const onStdoutError = (err: Error) => {
    if (isBrokenPipeError(err)) {
      stdoutBroken = true;
      ac.abort();
      return;
    }
    throw err;
  };
  const onStderrError = (err: Error) => {
    if (isBrokenPipeError(err)) return;
    throw err;
  };

  if (!parsed.json) {
    process.stdout.on('error', onStdoutError);
    process.stderr.on('error', onStderrError);
  }

  try {
    const res = await cell.exec(script, {
      tier: effectiveTier,
      cwd: effectiveCwd,
      stdin: stdinData,
      timeoutMs: effectiveTimeoutMs,
      signal: ac.signal,
      atomic: parsed.atomic,
      rollbackOnNonZeroExit: parsed.atomic,
      onStdoutChunk: parsed.json
        ? undefined
        : (chunk) => {
            streamedStdout = true;
            if (!stdoutBroken && !writeStreamChunk(process.stdout, chunk)) {
              stdoutBroken = true;
              ac.abort();
            }
          },
      onStderrChunk: parsed.json
        ? undefined
        : (chunk) => {
            streamedStderr = true;
            writeStreamChunk(process.stderr, chunk);
          },
      quickjs:
        effectiveMemMiB || jsLanguage || scriptFilename
          ? {
              memoryLimitBytes: effectiveMemMiB ? effectiveMemMiB * 1024 * 1024 : undefined,
              language: jsLanguage,
              filename: scriptFilename,
            }
          : undefined,
      monty:
        effectiveMemMiB || scriptFilename
          ? {
              memoryLimitBytes: effectiveMemMiB ? effectiveMemMiB * 1024 * 1024 : undefined,
              scriptName: scriptFilename,
            }
          : undefined,
    });

    if (parsed.json) {
      console.log(JSON.stringify({ sandbox: sandboxName, ...res }, null, 2));
    } else {
      if (!streamedStdout && res.stdout && !stdoutBroken) {
        writeStreamChunk(process.stdout, Buffer.from(res.stdout, 'utf8'));
      }
      if (!streamedStderr && res.stderr) {
        writeStreamChunk(process.stderr, Buffer.from(res.stderr, 'utf8'));
      }
    }
    process.exitCode = stdoutBroken ? 0 : res.exitCode;
  } catch (err) {
    if (stdoutBroken && (err instanceof HostAbortedError || isBrokenPipeError(err))) {
      process.exitCode = 0;
      return;
    }
    throw err;
  } finally {
    if (!parsed.json) {
      process.stdout.off('error', onStdoutError);
      process.stderr.off('error', onStderrError);
    }
    await cell.close();
  }
}
