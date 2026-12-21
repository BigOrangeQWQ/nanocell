import * as fs from 'node:fs';
import * as path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

export interface JsVfsQuota {
  maxFileSize?: number;
  maxTotalSize?: number;
  maxNodes?: number;
}

export interface JsWriteFileOptions {
  mode?: number;
  recursive?: boolean;
}

export interface JsMkdirOptions {
  recursive?: boolean;
  mode?: number;
}

export interface JsRmOptions {
  recursive?: boolean;
  force?: boolean;
}

export interface JsVfsStat {
  ino: number;
  type: 'file' | 'dir' | 'symlink';
  mode: number;
  size: number;
  uid: number;
  gid: number;
  nlink: number;
  atimeMs: number;
  mtimeMs: number;
  ctimeMs: number;
  rev: number;
}

export interface JsVfsDirent {
  name: string;
  type: 'file' | 'dir' | 'symlink';
  ino: number;
}

export interface JsVfsChange {
  rev: number;
  path: string;
  op: 'create' | 'modify' | 'delete' | 'chmod' | 'rename';
  type: 'file' | 'dir' | 'symlink';
  mtimeMs: number;
}

export interface JsSnapshotInfo {
  id: string;
  name: string | null;
  rev: number;
  createdAt: number;
  nodeCount: number;
}

export interface JsDiffEntry {
  path: string;
  kind: 'added' | 'modified' | 'deleted';
  type: 'file' | 'dir' | 'symlink';
  oldSize?: number;
  newSize?: number;
  oldHash?: string;
  newHash?: string;
}

export interface JsGcResult {
  removedBlobs: number;
  freedBytes: number;
}

export interface JsMountInfo {
  guestPath: string;
  hostDir: string;
  mode: 'cow' | 'ro';
}

export interface JsCommitResult {
  added: number;
  modified: number;
  deleted: number;
}

export interface JsFsPolicyRule {
  prefix: string;
  access: 'rw' | 'ro' | 'list' | 'deny';
}

export interface JsPolicyAuditEvent {
  ts: number;
  kind: string;
  path: string;
  op: string;
  reason: string;
}

export interface JsDeviceCallRequest {
  op: 'open' | 'read' | 'write' | 'close';
  path: string;
  handleId: number;
  read?: boolean;
  write?: boolean;
  truncate?: boolean;
  offset?: number;
  maxBytes?: number;
  data?: Buffer;
}

export interface JsDeviceCallResponse {
  handleId?: number;
  data?: Buffer;
  errorCode?: string;
  errorMessage?: string;
}

export interface JsEngineOptions {
  wasmDir?: string;
  aotCache?: boolean;
  aotCacheDir?: string;
  epochTickMs?: number;
  defaultMemoryLimitBytes?: number;
  poolingAllocator?: boolean;
  /** Toolbox `.wasm` components to skip, e.g. `["git", "curl"]`. `brush` is always loaded. */
  disabledWasm?: string[];
}

export interface JsAotLoadStats {
  name: string;
  cacheHit: boolean;
  loadMs: number;
  cwasmBytes: number;
}

export interface JsRegisterWasmOptions {
  argvPrefix?: string[];
  componentName?: string;
  /** Additional command aliases backed by the same WASI 0.3 component. */
  aliases?: string[];
}

export interface JsEngineAuditEvent {
  ts: number;
  kind: string;
  component: string;
  exitCode?: number;
  timedOut: boolean;
  durationMs: number;
  detail?: string;
}

export interface JsExecStats {
  durationMs: number;
  peakOpenHandles: number;
  leakedHandlesAfterTeardown: number;
}

export interface JsExecResult {
  exitCode: number;
  stdoutBytes: Buffer;
  stderrBytes: Buffer;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  timedOut: boolean;
  aborted: boolean;
  stats: JsExecStats;
  escalationHint?: string;
}

export interface JsHostCommandRequest {
  command: string;
  args: string[];
  env: Record<string, string>;
  cwd: string;
  stdin: Buffer;
}

export interface JsHostCommandResponse {
  exitCode: number;
  stdout?: Buffer | string;
  stderr?: Buffer | string;
}

export interface JsL2ToolboxMetadata {
  wasmFiles: string[];
  coreutilsCommands: string[];
  nativeBuiltinCommands: string[];
  wasmToolboxCommands: string[];
  defaultCommands: string[];
}

export interface JsExecOptions {
  args?: string[];
  cwd?: string;
  env?: Record<string, string>;
  stdin?: Buffer | string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  maxOpenHandles?: number;
  memoryLimitBytes?: number;
  atomic?: boolean;
  rollbackOnNonZeroExit?: boolean;
  allowNetwork?: boolean;
  networkPolicyJson?: string;
  disabledNativeCommands?: string[];
  ptcToolsDisplayDir?: string;
  onStdoutChunk?: (chunk: Buffer) => void;
  onStderrChunk?: (chunk: Buffer) => void;
  onAudit?: (event: JsEngineAuditEvent) => void;
  hostHandler?: (
    req: JsHostCommandRequest
  ) => Promise<JsHostCommandResponse | null | undefined>;
  ptcHandler?: (
    req: JsPtcToolRequest
  ) => Promise<JsPtcToolResponse | null | undefined>;
}

export interface JsVirtualBinOptions {
  hostCommands?: string[];
  userRegisteredTools?: string[];
  registerShellInterpreters?: boolean;
  l3Available?: boolean;
  l3Distro?: string;
}

export interface JsResolvedPtcSpec {
  catalogKey: string;
  dispatchName: string;
  effectiveNamespace: string;
  name: string;
  preset: boolean;
  maxBinaryInputBytes?: number;
}

export interface NativePtcRegistryHandle {
  upsertSpecs(specs: JsPtcToolSpec[]): void;
  replaceSpecs(specs: JsPtcToolSpec[]): void;
  removeTool(nameOrQualified: string): string | null;
  removeNamespace(namespace: string): string[];
  clear(): boolean;
  hasTool(nameOrQualified: string): boolean;
  resolveSpec(nameOrQualified: string): JsResolvedPtcSpec | null;
  listDispatchNames(): string[];
  listNamespaces(): string[];
  listSpecs(namespace?: string): JsPtcToolSpec[];
  recordCall(nameOrCatalogKey: string): void;
  getUsageSnapshotJson(): string;
  resetUsage(): void;
  restoreUsageJson(rawJson: string): void;
  renderAll(language: string, displayToolsDir?: string, full?: boolean): string;
  renderNamespace(namespace: string, language: string, displayToolsDir?: string): string;
  generateStubs(language: string): string;
  generateFiles(): Record<string, string>;
}

export interface NativeVfsHandle {
  readFile(path: string): Buffer;
  readTextFile(path: string): string;
  writeFile(path: string, data: Uint8Array | string, opts?: JsWriteFileOptions): void;
  appendFile(path: string, data: Uint8Array | string): void;
  truncate(path: string, length?: number): void;
  readAt(path: string, offset: number, length: number): Buffer;
  readAtInto(path: string, offset: number, dst: Uint8Array): number;
  writeAt(path: string, offset: number, data: Uint8Array): number;
  mkdir(path: string, opts?: JsMkdirOptions): void;
  readdir(path: string): JsVfsDirent[];
  rmdir(path: string, recursive?: boolean): void;
  stat(path: string): JsVfsStat;
  lstat(path: string): JsVfsStat;
  exists(path: string): boolean;
  unlink(path: string): void;
  rm(path: string, opts?: JsRmOptions): void;
  rename(oldPath: string, newPath: string): void;
  copyFile(src: string, dst: string): void;
  chmod(path: string, mode: number): void;
  utimes(path: string, atimeMs: number, mtimeMs: number): void;
  symlink(target: string, linkPath: string): void;
  readlink(path: string): string;
  realpath(path: string): string;
  link(existingPath: string, newPath: string): void;
  beginTx(): void;
  commitTx(): void;
  rollbackTx(): void;
  snapshot(name?: string): JsSnapshotInfo;
  listSnapshots(): JsSnapshotInfo[];
  rollback(snapshotId: string): void;
  diff(fromSnapshotId: string, toSnapshotId?: string): JsDiffEntry[];
  deleteSnapshot(snapshotId: string): void;
  getRev(): number;
  getChangesSince(rev: number): JsVfsChange[];
  gc(): JsGcResult;
  openInode(path: string, followLast?: boolean): number;
  closeInode(ino: number): void;
  statInode(ino: number): JsVfsStat;
  readInodeAt(ino: number, offset: number, length: number): Buffer;
  writeInodeAt(ino: number, offset: number, data: Uint8Array): number;
  appendInode(ino: number, data: Uint8Array): number;
  truncateInode(ino: number, length?: number): void;
  readdirInode(ino: number): JsVfsDirent[];
  mountHostDir(
    guestPath: string,
    hostDir: string,
    mode?: 'cow' | 'ro',
    upperFilename?: string,
    quota?: JsVfsQuota,
    validateWindowsFilenames?: boolean
  ): void;
  mountMemory(guestPath: string, quota?: JsVfsQuota): void;
  mountTmpfs(guestPath: string, quota?: JsVfsQuota): void;
  mountVirtualFiles(guestPath: string, files: Record<string, string>, mode?: number): void;
  mountBuiltinStdlib(): void;
  syncPtcTools(ptcToolsDir: string, specs: JsPtcToolSpec[]): void;
  syncPtcRegistry(ptcToolsDir: string, registry: NativePtcRegistryHandle): void;
  syncVirtualBin(catalog: Record<string, string[]>): void;
  syncVirtualBinFromEngine(
    engine?: NativeEngineHandle,
    opts?: JsVirtualBinOptions
  ): string[];
  mountVirtualHostDir(guestPath: string, hostDir: string): void;
  mountAlias(aliasGuestPath: string, existingGuestPath: string): void;
  unmount(guestPath: string): void;
  listMounts(): JsMountInfo[];
  hasOverlay(): boolean;
  diffFromHost(guestPath?: string): JsDiffEntry[];
  commitToHost(checkCaseConflicts?: boolean, guestPath?: string): JsCommitResult;
  discardOverlay(guestPath?: string): void;
}

export interface NativeVfsConstructor {
  sqlite(filename?: string, quota?: JsVfsQuota): NativeVfsHandle;
  memory(): NativeVfsHandle;
  overlay(
    lowerDir: string,
    upperFilename?: string,
    quota?: JsVfsQuota,
    mountPoint?: string,
    validateWindowsFilenames?: boolean
  ): NativeVfsHandle;
  withPolicy(
    base: NativeVfsHandle,
    rules: JsFsPolicyRule[],
    defaultAccess?: string,
    onAudit?: (event: JsPolicyAuditEvent) => void
  ): NativeVfsHandle;
}

export interface NativeDeviceRegistryHandle {
  registerJsDevice(
    devicePath: string,
    deviceType: string,
    handler: (req: JsDeviceCallRequest) => JsDeviceCallResponse
  ): void;
  unregister(devicePath: string): boolean;
}

export interface NativeAbortHandleBinding {
  abort(): void;
  isAborted(): boolean;
}

export interface NativeEngineHandle {
  createAbortHandle(): NativeAbortHandleBinding;
  listCommands(): string[];
  hasCommand(cmdName: string): boolean;
  registerWasip3File(
    cmdName: string,
    wasmPath: string,
    opts?: JsRegisterWasmOptions
  ): JsAotLoadStats;
  registerWasip3Bytes(
    cmdName: string,
    wasmBytes: Buffer,
    opts?: JsRegisterWasmOptions
  ): Promise<JsAotLoadStats>;
  registerWasmFile(
    cmdName: string,
    wasmPath: string,
    opts?: JsRegisterWasmOptions
  ): JsAotLoadStats;
  registerWasmBytes(
    cmdName: string,
    wasmBytes: Buffer,
    opts?: JsRegisterWasmOptions
  ): Promise<JsAotLoadStats>;
  execBash(
    vfs: NativeVfsHandle,
    script: string,
    opts?: JsExecOptions,
    devices?: NativeDeviceRegistryHandle,
    abortHandle?: NativeAbortHandleBinding,
    nativePtc?: NativePtcRegistryHandle
  ): Promise<JsExecResult>;
  execJs(
    code: string,
    opts?: JsQuickJsExecOptions,
    nativeVfs?: NativeVfsHandle,
    abortHandle?: NativeL1AbortHandleBinding,
    nativePtc?: NativePtcRegistryHandle
  ): Promise<JsQuickJsExecResult>;
  execPy(
    code: string,
    opts?: JsMontyExecOptions,
    nativeVfs?: NativeVfsHandle,
    abortHandle?: NativeL1AbortHandleBinding,
    nativePtc?: NativePtcRegistryHandle
  ): Promise<JsMontyExecResult>;
}

export interface JsL1VfsRequest {
  op: string;
  path: string;
  path2?: string;
  data?: Buffer;
  offset?: number;
  recursive?: boolean;
  force?: boolean;
}

export interface JsL1VfsResponse {
  ok?: boolean;
  text?: string;
  data?: Buffer;
  json?: string;
  errorCode?: string;
  errorMessage?: string;
}

export interface NativeL1AbortHandleBinding {
  abort(): void;
  isAborted(): boolean;
}

export interface JsPtcToolSpec {
  name: string;
  namespace?: string;
  namespaceDescription?: string;
  description?: string;
  parametersSchemaJson?: string;
  outputSchemaJson?: string;
  returnsBinary?: boolean;
  maxBinaryInputBytes?: number;
  preset?: boolean;
}

export interface JsPtcToolRequest {
  tool: string;
  namespace: string;
  name: string;
  argsJson: string;
  binaryInput?: Buffer;
  cwd: string;
}

export interface JsPtcToolResponse {
  ok: boolean;
  kind?: 'json' | 'text' | 'binary';
  dataJson?: string;
  text?: string;
  binary?: Buffer;
  mediaType?: string;
  error?: string;
}

export interface JsQuickJsExecOptions {
  language?: 'ts' | 'js';
  cwd?: string;
  filename?: string;
  env?: Record<string, string>;
  stdin?: string;
  argv?: string[];
  ptcToolNames?: string[];
  ptcSpecs?: JsPtcToolSpec[];
  ptcUsageJson?: string;
  ptcToolsDisplayDir?: string;
  timeoutMs?: number;
  memoryLimitBytes?: number;
  maxStackSizeBytes?: number;
  maxOutputBytes?: number;
  allowNetwork?: boolean;
  networkPolicyJson?: string;
  wrapAsyncIife?: boolean;
  onStdoutChunk?: (chunk: Buffer) => void;
  onStderrChunk?: (chunk: Buffer) => void;
  ptcHandler?: (
    req: JsPtcToolRequest
  ) => Promise<JsPtcToolResponse | null | undefined>;
  vfsBridge?: (req: JsL1VfsRequest) => JsL1VfsResponse;
}

export interface JsQuickJsExecResult {
  exitCode: number;
  valueJson?: string;
  error?: string;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  timedOut: boolean;
  aborted: boolean;
  durationMs: number;
  networkBlockedCount?: number;
  networkBlockedTargets?: string[];
  escalationHint?: string;
}

export interface JsMontyExecOptions {
  cwd?: string;
  scriptName?: string;
  env?: Record<string, string>;
  stdin?: string;
  argv?: string[];
  inputsJson?: string;
  ptcToolNames?: string[];
  ptcSpecs?: JsPtcToolSpec[];
  ptcUsageJson?: string;
  ptcToolsDisplayDir?: string;
  timeoutMs?: number;
  memoryLimitBytes?: number;
  maxRecursionDepth?: number;
  maxOutputBytes?: number;
  allowNetwork?: boolean;
  networkPolicyJson?: string;
  wrapAsyncIife?: boolean;
  onStdoutChunk?: (chunk: Buffer) => void;
  onStderrChunk?: (chunk: Buffer) => void;
  ptcHandler?: (
    req: JsPtcToolRequest
  ) => Promise<JsPtcToolResponse | null | undefined>;
  vfsBridge?: (req: JsL1VfsRequest) => JsL1VfsResponse;
}

export interface JsMontyExecResult {
  exitCode: number;
  valueJson?: string;
  error?: string;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  timedOut: boolean;
  aborted: boolean;
  durationMs: number;
  networkBlockedCount?: number;
  networkBlockedTargets?: string[];
  escalationHint?: string;
}

export interface NativeAddonBinding {
  NativeVfs: NativeVfsConstructor;
  NativeDeviceRegistry: new (randomSeed?: number) => NativeDeviceRegistryHandle;
  NativeEngine: new (opts?: JsEngineOptions) => NativeEngineHandle;
  NativeL1AbortHandle: new () => NativeL1AbortHandleBinding;
  NativePtcRegistry: new (
    maxConcurrent?: number,
    defaultMaxBinaryInputBytes?: number
  ) => NativePtcRegistryHandle;
  getL2ToolboxMetadata(): JsL2ToolboxMetadata;
  execQuickjs(
    code: string,
    opts?: JsQuickJsExecOptions,
    nativeVfs?: NativeVfsHandle,
    abortHandle?: NativeL1AbortHandleBinding,
    nativePtc?: NativePtcRegistryHandle
  ): Promise<JsQuickJsExecResult>;
  execMonty(
    code: string,
    opts?: JsMontyExecOptions,
    nativeVfs?: NativeVfsHandle,
    abortHandle?: NativeL1AbortHandleBinding,
    nativePtc?: NativePtcRegistryHandle
  ): Promise<JsMontyExecResult>;
  generatePtcStubs(specs: JsPtcToolSpec[], language: 'ts' | 'py' | string): string;
  generatePtcToolFiles(specs: JsPtcToolSpec[]): Record<string, string>;
  getBuiltinStdlibFiles(): Record<string, string>;
  parsePtcToolsJson(
    rawJson: string,
    defaultNamespace?: string,
    defaultNamespaceDescription?: string,
    preset?: boolean
  ): JsPtcToolSpec[];
  renderPtcAll(
    specs: JsPtcToolSpec[],
    language: 'ts' | 'py' | string,
    usageJson?: string,
    displayToolsDir?: string,
    full?: boolean
  ): string;
  renderPtcNamespace(
    specs: JsPtcToolSpec[],
    namespace: string,
    language: 'ts' | 'py' | string,
    displayToolsDir?: string
  ): string;
}

let cachedBinding: NativeAddonBinding | null = null;

function resolvePlatformTriple(): {
  platformTag: string;
  packageName: string;
  minPackageName: string;
} {
  const { platform, arch } = process;
  if (platform === 'darwin' && arch === 'arm64') {
    return {
      platformTag: 'darwin-arm64',
      packageName: '@nanocell/native-darwin-arm64',
      minPackageName: '@nanocell/native-min-darwin-arm64',
    };
  }
  if (platform === 'linux' && arch === 'x64') {
    return {
      platformTag: 'linux-x64-gnu',
      packageName: '@nanocell/native-linux-x64-gnu',
      minPackageName: '@nanocell/native-min-linux-x64-gnu',
    };
  }
  if (platform === 'linux' && arch === 'arm64') {
    return {
      platformTag: 'linux-arm64-gnu',
      packageName: '@nanocell/native-linux-arm64-gnu',
      minPackageName: '@nanocell/native-min-linux-arm64-gnu',
    };
  }
  if (platform === 'win32' && arch === 'x64') {
    return {
      platformTag: 'win32-x64-msvc',
      packageName: '@nanocell/native-win32-x64-msvc',
      minPackageName: '@nanocell/native-min-win32-x64-msvc',
    };
  }
  throw new Error(
    `Unsupported platform for @nanocell/native: ${platform}-${arch} (supported: darwin-arm64, linux-x64-gnu, linux-arm64-gnu, win32-x64-msvc)`
  );
}

export function loadNativeBinding(): NativeAddonBinding {
  if (cachedBinding) {
    return cachedBinding;
  }

  const req = createRequire(import.meta.url);
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const { platformTag, packageName, minPackageName } = resolvePlatformTriple();

  const envPath = process.env.NANOCELL_NATIVE_PATH?.trim();
  if (envPath) {
    cachedBinding = req(path.resolve(envPath)) as NativeAddonBinding;
    return cachedBinding;
  }

  const localCandidates = [
    path.resolve(__dirname, `../native/nanocell.${platformTag}.node`),
    path.resolve(__dirname, `../npm/${platformTag}/nanocell.${platformTag}.node`),
    path.resolve(__dirname, `../../native/nanocell.${platformTag}.node`),
    path.resolve(__dirname, `../native/nanocell.node`),
  ];

  for (const p of localCandidates) {
    if (fs.existsSync(p)) {
      cachedBinding = req(p) as NativeAddonBinding;
      return cachedBinding;
    }
  }

  for (const pkg of [packageName, minPackageName]) {
    try {
      cachedBinding = req(pkg) as NativeAddonBinding;
      return cachedBinding;
    } catch {
      // Try next optional native package candidate
    }
  }

  try {
    cachedBinding = req(packageName) as NativeAddonBinding;
    return cachedBinding;
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Unable to locate @nanocell/native binary for ${platformTag}.\n` +
        `Tried local paths:\n${localCandidates.map((p) => `  - ${p}`).join('\n')}\n` +
        `And optional package '${packageName}': ${detail}`
    );
  }
}
