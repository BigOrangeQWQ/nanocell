import type { Vfs } from '@nanocell/vfs';
import type { AuditSink } from './audit.js';
import { HostCommandBus } from './command-bus.js';
import {
  VirtualDeviceRegistry,
  type DefaultDevicesOptions,
} from './devices.js';
import { PolicyVfs, type PolicyVfsOptions } from './policy.js';
import { PtcToolBus } from './ptc-bus.js';

const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
const DEFAULT_MAX_OPEN_HANDLES = 256;

export interface WasiHostOptions {
  vfs: Vfs;
  policy?: PolicyVfsOptions;
  /** Optional pre-wrapped policy VFS (e.g. Rust `NativeVfsAdapter.withPolicy(...)`) used as `host.vfs` while keeping `rawVfs` and `policyOptions`. */
  policyVfs?: Vfs;
  commandBus?: HostCommandBus;
  ptcBus?: PtcToolBus;
  /** Optional custom `VirtualDeviceRegistry` (`devfs`). Defaults to standard POSIX devices. */
  devices?: VirtualDeviceRegistry;
  /** Options forwarded when creating the default device registry (ignored if `devices` is passed). */
  deviceOptions?: DefaultDevicesOptions;
  onAudit?: AuditSink;
  /** Default max open descriptors per execution (default 256). */
  maxOpenHandles?: number;
  /** Default max stdout/stderr bytes captured per stream (default 256 KiB). */
  maxOutputBytes?: number;
}

export interface WasiExecStats {
  peakOpenHandles: number;
  leakedHandlesAfterTeardown: number;
  leakedTimersAfterTeardown: number;
  durationMs: number;
}

export interface WasiRunResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  /** Zero-copy V8 external Buffer transferred from Rust Wasmtime (`0 memcpy`) when available. */
  readonly stdoutBytes?: Uint8Array;
  /** Zero-copy V8 external Buffer transferred from Rust Wasmtime (`0 memcpy`) when available. */
  readonly stderrBytes?: Uint8Array;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  stats: WasiExecStats;
}

/**
 * Capability & microkernel host context shared across the Core Sandbox (QuickJS / Monty /
 * Wasmtime 51 Brush + WASI toolbox) and OS Sandbox (Wasm-Linux / native OS sandbox / Docker):
 * unifies `PolicyVfs`, `HostCommandBus`, `PtcToolBus`, `VirtualDeviceRegistry`,
 * audit logging, and resource limits.
 */
export class WasiHost {
  readonly rawVfs: Vfs;
  readonly vfs: Vfs;
  readonly commandBus: HostCommandBus;
  readonly ptcBus: PtcToolBus;
  readonly devices: VirtualDeviceRegistry;
  readonly policyOptions?: PolicyVfsOptions;
  readonly deviceOptions?: DefaultDevicesOptions;
  readonly auditSink?: AuditSink;
  readonly maxOpenHandles: number;
  readonly maxOutputBytes: number;

  constructor(opts: WasiHostOptions) {
    this.rawVfs = opts.vfs;
    this.auditSink = opts.onAudit;
    this.policyOptions = opts.policy;
    this.deviceOptions = opts.deviceOptions;
    this.maxOpenHandles = opts.maxOpenHandles ?? DEFAULT_MAX_OPEN_HANDLES;
    this.maxOutputBytes = opts.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
    this.commandBus = opts.commandBus ?? new HostCommandBus({ onAudit: opts.onAudit });
    this.ptcBus = opts.ptcBus ?? new PtcToolBus({ onAudit: opts.onAudit });
    this.devices = opts.devices ?? new VirtualDeviceRegistry();

    if (opts.policyVfs) {
      this.vfs = opts.policyVfs;
    } else if (opts.policy) {
      this.vfs = new PolicyVfs(opts.vfs, {
        ...opts.policy,
        onAudit: opts.policy.onAudit ?? opts.onAudit,
      });
    } else {
      this.vfs = opts.vfs;
    }
  }
}

export function createWasiHost(opts: WasiHostOptions): WasiHost {
  return new WasiHost(opts);
}
