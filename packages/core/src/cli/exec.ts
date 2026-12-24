import * as fs from 'node:fs';
import * as path from 'node:path';
import { HostAbortedError, type NanocellConfigFile, type RequestedRuntime } from '../index.js';
import type { ParsedCli } from './args.js';
import {
  ensureJspiIfNeeded,
  isBrokenPipeError,
  openPersistedSandbox,
  readAllStdin,
  writeStreamChunk,
} from './helpers.js';

function inferFileExecutionHints(filePath: string): {
  runtime?: RequestedRuntime;
  jsLanguage?: 'ts' | 'js';
  filename: string;
} {
  const ext = path.extname(filePath).toLowerCase();
  const filename = path.basename(filePath);
  if (ext === '.ts' || ext === '.mts' || ext === '.cts' || ext === '.tsx') {
    return { runtime: 'ts', jsLanguage: 'ts', filename };
  }
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') {
    return { runtime: 'js', jsLanguage: 'js', filename };
  }
  if (ext === '.py') {
    return { runtime: 'py', filename };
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

  let effectiveRuntime = parsed.runtimeExplicit
    ? parsed.runtime
    : (config?.runtime ?? parsed.runtime);
  const effectiveCwd = parsed.cwd ?? config?.workDir;
  const effectiveTimeoutMs = parsed.timeoutMs ?? config?.timeoutMs;
  const effectiveMemMiB = parsed.memMiB ?? config?.memMiB;
  const effectiveNoOs = parsed.noOs || config?.os?.enabled === false;
  const effectiveOsBackend = parsed.osBackend ?? config?.os?.backend;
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
    if (!parsed.runtimeExplicit && hints.runtime) {
      effectiveRuntime = hints.runtime;
      jsLanguage = hints.jsLanguage;
    } else if (effectiveRuntime === 'ts' || effectiveRuntime === 'js') {
      jsLanguage = effectiveRuntime;
    }
  }

  // Re-exec with JSPI (if needed for Wasm-Linux OS Sandbox) BEFORE reading process.stdin so piped stdin is preserved!
  ensureJspiIfNeeded({
    ...parsed,
    runtime: effectiveRuntime,
    noOs: effectiveNoOs,
    osBackend: effectiveOsBackend,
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
    noOs: effectiveNoOs,
    memMiB: effectiveMemMiB,
    osBackend: effectiveOsBackend,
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
      runtime: effectiveRuntime,
      cwd: effectiveCwd,
      stdin: stdinData,
      timeoutMs: effectiveTimeoutMs,
      signal: ac.signal,
      memoryLimitBytes: effectiveMemMiB ? effectiveMemMiB * 1024 * 1024 : undefined,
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
