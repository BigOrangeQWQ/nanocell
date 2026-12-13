import { joinPath, normalizePath, type Vfs } from '@nanocell/vfs';
import type { HostCommandHandler } from '@nanocell/wasi-host';
import type { QuickJsRuntime } from '@nanocell/runtime-quickjs';
import type { MontyRuntime } from '@nanocell/runtime-monty';

const textDecoder = new TextDecoder();

function resolvePath(cwd: string, p: string): string {
  if (p.startsWith('/')) return normalizePath(p);
  return joinPath(cwd, p);
}

/**
 * Create a shell command handler (`node` / `qjs`) backed by L1 QuickJS-WASM (`QuickJsRuntime`).
 * Supports:
 * - `node -e "<code>"` / `--eval "<code>"`
 * - `node -p "<expr>"` / `--print "<expr>"`
 * - `node <script.js|script.ts> [args...]`
 * - `echo "console.log(1)" | node` (stdin script)
 * - `node -v` / `--version`
 */
export function createQuickJsShellHandler(
  getQuickJs: () => QuickJsRuntime,
  getVfs: () => Vfs
): HostCommandHandler {
  return async (req) => {
    const args = req.args;
    const stdinText = req.stdin.byteLength > 0 ? textDecoder.decode(req.stdin) : '';
    const cwd = normalizePath(req.cwd || '/');

    let evalCode: string | null = null;
    let printExpr = false;
    let scriptPath: string | null = null;
    let scriptArgs: string[] = [];

    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      if (a === '-v' || a === '--version') {
        return { exitCode: 0, stdout: 'v24.0.0-nanocell-quickjs\n' };
      }
      if (a === '-e' || a === '--eval') {
        evalCode = args[++i] ?? '';
        scriptArgs = args.slice(i + 1);
        break;
      }
      if (a === '-p' || a === '--print') {
        evalCode = args[++i] ?? '';
        printExpr = true;
        scriptArgs = args.slice(i + 1);
        break;
      }
      if (a === '--') {
        scriptPath = args[i + 1] ?? null;
        scriptArgs = args.slice(i + 2);
        break;
      }
      if (a.startsWith('-')) {
        return { exitCode: 2, stderr: `${req.command}: unsupported option '${a}'\n` };
      }
      scriptPath = a;
      scriptArgs = args.slice(i + 1);
      break;
    }

    let source: string;
    let filename = 'eval.ts';
    let argv: string[];

    if (evalCode !== null) {
      source = printExpr ? `console.log(${evalCode});` : evalCode;
      argv = [req.command, ...scriptArgs];
    } else if (scriptPath !== null) {
      const fullPath = resolvePath(cwd, scriptPath);
      try {
        source = getVfs().readTextFile(fullPath);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { exitCode: 1, stderr: `${req.command}: cannot read '${scriptPath}': ${msg}\n` };
      }
      filename = scriptPath;
      argv = [req.command, scriptPath, ...scriptArgs];
    } else if (stdinText.length > 0) {
      source = stdinText;
      filename = '<stdin>.ts';
      argv = [req.command];
    } else {
      return { exitCode: 0, stdout: '' };
    }

    const res = await getQuickJs().exec(source, {
      language: filename.endsWith('.js') || filename.endsWith('.mjs') ? 'js' : 'ts',
      cwd,
      env: req.env,
      stdin: evalCode !== null || scriptPath !== null ? stdinText : '',
      argv,
      filename,
    });
    return {
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
    };
  };
}

/**
 * Create a shell command handler (`python3` / `python`) backed by L1 Monty (`MontyRuntime`).
 * Supports:
 * - `python3 -c "<code>" [args...]`
 * - `python3 <script.py> [args...]`
 * - `echo "print(1+2)" | python3` (stdin script)
 * - `python3 -V` / `--version`
 */
export function createMontyShellHandler(
  getMonty: () => MontyRuntime,
  getVfs: () => Vfs
): HostCommandHandler {
  return async (req) => {
    const args = req.args;
    const stdinText = req.stdin.byteLength > 0 ? textDecoder.decode(req.stdin) : '';
    const cwd = normalizePath(req.cwd || '/');

    let inlineCode: string | null = null;
    let scriptPath: string | null = null;
    let scriptArgs: string[] = [];

    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      if (a === '-V' || a === '--version') {
        return { exitCode: 0, stdout: 'Python 3.12.0 (nanocell-monty)\n' };
      }
      if (a === '-c') {
        inlineCode = args[++i] ?? '';
        scriptArgs = args.slice(i + 1);
        break;
      }
      if (a === '-u' || a === '-B' || a === '-s' || a === '-E' || a === '-I') {
        // Common harmless Python flags accepted for compatibility
        continue;
      }
      if (a === '-') {
        scriptArgs = args.slice(i + 1);
        break;
      }
      if (a === '--') {
        scriptPath = args[i + 1] ?? null;
        scriptArgs = args.slice(i + 2);
        break;
      }
      if (a.startsWith('-')) {
        return { exitCode: 2, stderr: `${req.command}: unsupported option '${a}'\n` };
      }
      scriptPath = a;
      scriptArgs = args.slice(i + 1);
      break;
    }

    let source: string;
    let scriptName = 'main.py';
    let argv: string[];

    if (inlineCode !== null) {
      source = inlineCode;
      scriptName = '<string>';
      argv = ['-c', ...scriptArgs];
    } else if (scriptPath !== null) {
      const fullPath = resolvePath(cwd, scriptPath);
      try {
        source = getVfs().readTextFile(fullPath);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { exitCode: 1, stderr: `${req.command}: can't open file '${scriptPath}': ${msg}\n` };
      }
      scriptName = scriptPath;
      argv = [scriptPath, ...scriptArgs];
    } else if (stdinText.length > 0) {
      source = stdinText;
      scriptName = '<stdin>';
      argv = ['-', ...scriptArgs];
    } else {
      return { exitCode: 0, stdout: '' };
    }

    const res = await getMonty().exec(source, {
      cwd,
      env: req.env,
      stdin: inlineCode !== null || scriptPath !== null ? stdinText : '',
      argv,
      scriptName,
    });
    return {
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
    };
  };
}
