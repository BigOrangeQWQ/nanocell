// Node-compatible process module (/usr/lib/nanocell/js/process.js)
const proc = globalThis.process;

export const env = proc.env;
export const argv = proc.argv;
export const argv0 = proc.argv0;
export const execArgv = proc.execArgv;
export const execPath = proc.execPath;
export const cwd = proc.cwd;
export const chdir = proc.chdir;
export const exit = proc.exit;
export const nextTick = proc.nextTick;
export const stdout = proc.stdout;
export const stderr = proc.stderr;
export const stdin = proc.stdin;
export const platform = proc.platform;
export const arch = proc.arch;
export const version = proc.version;
export const versions = proc.versions;
export const pid = proc.pid;
export const ppid = proc.ppid;
export const hrtime = proc.hrtime;
export const uptime = proc.uptime;

export default proc;
