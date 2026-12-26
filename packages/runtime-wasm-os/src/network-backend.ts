import * as dgram from 'node:dgram';
import * as dns from 'node:dns';
import * as net from 'node:net';
import type { NetBackend, NetConnection, NetConnectionEvents } from '@nanocell/unkernel';

const DEFAULT_MAX_TCP_CONNECTIONS = 64;
const DEFAULT_MAX_UDP_SOCKETS = 32;
const DEFAULT_MAX_SOCKET_BUFFERED_BYTES = 2 * 1024 * 1024; // 2 MiB upload cap per socket
const DEFAULT_CONNECT_TIMEOUT_MS = 20_000;
const DEFAULT_IDLE_TIMEOUT_MS = 60_000;
const DEFAULT_MAX_CONCURRENT_DNS = 4;
const DEFAULT_DNS_TIMEOUT_MS = 5_000;
const MAX_UDP_QUEUE = 64;

export interface WasmOsNetworkPolicy {
  /**
   * Allow connections to private, loopback, link-local, Docker, and cloud metadata IPs
   * (RFC1918, `127.0.0.0/8`, `169.254.0.0/16`, `100.64.0.0/10`, etc.).
   * Default: `false` (blocked to prevent SSRF to host/LAN/IMDS).
   */
  allowPrivateNetworks?: boolean;
  /** Optional allowlist of hostnames or wildcard patterns (e.g. `'*.github.com'`). */
  allowedHosts?: readonly string[];
  /** Optional blocklist of hostnames or wildcard patterns (takes precedence over `allowedHosts`). */
  blockedHosts?: readonly string[];
  /**
   * Allow raw guest UDP flows (outside virtual DHCP & DNS, which `unkernel` handles via `lookup()`).
   * Default: `false` (blocks arbitrary UDP floods / internal UDP probing).
   */
  allowUdp?: boolean;
  /** Maximum concurrent host TCP sockets opened by the guest. Default: `64`. */
  maxTcpConnections?: number;
  /** Maximum concurrent host UDP sockets when `allowUdp: true`. Default: `32`. */
  maxUdpSockets?: number;
  /** Maximum queued write bytes per TCP socket before aborting the flow. Default: `2 MiB`. */
  maxSocketBufferedBytes?: number;
  /** TCP connect timeout in milliseconds. Default: `20000`. */
  connectTimeoutMs?: number;
  /** TCP idle timeout in milliseconds (prevents `CLOSE_WAIT` leaks). Default: `60000`. */
  idleTimeoutMs?: number;
  /** Maximum concurrent `dns.lookup` calls to avoid starving Node's libuv threadpool. Default: `4`. */
  maxConcurrentDns?: number;
  /** Timeout per DNS lookup in milliseconds. Default: `5000`. */
  dnsTimeoutMs?: number;
}

export interface HardenedNetBackend extends NetBackend {
  /** Dynamically enable or disable outbound network access (used for per-exec `allowNetwork: false`). */
  setEnabled(enabled: boolean): void;
  readonly enabled: boolean;
  readonly activeTcpConnections: number;
  readonly activeUdpSockets: number;
  close(): void;
}

function parseIpv4(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = ((value << 8) | n) >>> 0;
  }
  return value;
}

/**
 * Returns `true` if `ip` is a loopback, RFC1918 private, link-local / cloud metadata (IMDS),
 * CGNAT, multicast, broadcast, or reserved non-global IP address.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const trimmed = ip.trim().toLowerCase();
  if (!trimmed) return true;

  // Handle IPv4-mapped IPv6 addresses such as `::ffff:169.254.169.254` or `::ffff:7f00:1`
  if (trimmed.startsWith('::ffff:')) {
    const tail = trimmed.slice('::ffff:'.length);
    if (tail.includes('.')) {
      return isPrivateOrReservedIp(tail);
    }
    const hexParts = tail.split(':');
    if (hexParts.length === 2) {
      const hi = Number.parseInt(hexParts[0]!, 16);
      const lo = Number.parseInt(hexParts[1]!, 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateOrReservedIp(ipv4);
      }
    }
    return true;
  }

  const ipv4 = parseIpv4(trimmed);
  if (ipv4 !== null) {
    const a = (ipv4 >>> 24) & 0xff;
    const b = (ipv4 >>> 16) & 0xff;
    const c = (ipv4 >>> 8) & 0xff;
    if (a === 0) return true; // 0.0.0.0/8 (this network)
    if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT / Tailscale)
    if (a === 127) return true; // 127.0.0.0/8 (loopback)
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local & cloud IMDS)
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918 / Docker)
    if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 (IETF)
    if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 (TEST-NET-1)
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
    if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmark)
    if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
    if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
    if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255
    return false;
  }

  // IPv6 private / loopback / link-local / multicast ranges
  if (trimmed.includes(':')) {
    if (trimmed === '::' || trimmed === '::1') return true;
    const first = trimmed.split(':')[0] ?? '';
    const firstWord = Number.parseInt(first || '0', 16);
    if (!Number.isFinite(firstWord)) return true;
    if ((firstWord & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((firstWord & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((firstWord & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    return false;
  }

  // Not a recognized IP literal
  return false;
}

function matchHostPattern(hostname: string, pattern: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/\.$/, '');
  const p = pattern.trim().toLowerCase().replace(/\.$/, '');
  if (!h || !p) return false;
  if (p === '*') return true;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1); // `.example.com`
    return h.endsWith(suffix) && h.length > suffix.length;
  }
  return h === p;
}

function isHostPermitted(host: string, policy: WasmOsNetworkPolicy): boolean {
  if (policy.blockedHosts?.some((p) => matchHostPattern(host, p))) {
    return false;
  }
  if (policy.allowedHosts && policy.allowedHosts.length > 0) {
    return policy.allowedHosts.some((p) => matchHostPattern(host, p));
  }
  return true;
}

function makeDeniedConnection(ev: NetConnectionEvents, message: string): NetConnection {
  let closed = false;
  const err = Object.assign(new Error(message), { code: 'EACCES' });
  queueMicrotask(() => {
    if (!closed) {
      closed = true;
      ev.onClose(err);
    }
  });
  return {
    write() {},
    end() {},
    destroy() {
      closed = true;
    },
    pause() {},
    resume() {},
    get buffered() {
      return 0;
    },
  };
}

/**
 * Hardened `NetBackend` for `unkernel` replacing raw `directBackend()`.
 *
 * Defends the host against:
 * - SSRF to cloud metadata (`169.254.169.254`), RFC1918 LAN, Docker bridges, and loopback services
 * - Host FD exhaustion via unbounded guest TCP sockets (`maxTcpConnections`)
 * - Host heap OOM via unchecked TCP upload buffering (`maxSocketBufferedBytes`)
 * - Libuv threadpool starvation via unbounded `dns.lookup` concurrency (`maxConcurrentDns` + timeout)
 * - Arbitrary UDP floods / internal UDP probing (disabled by default; virtual DHCP/DNS still works)
 * - Event-loop exit hangs (`unref()` on timers and UDP sockets) and `CLOSE_WAIT` leaks (`idleTimeoutMs`)
 * - Per-exec `allowNetwork: false` enforcement via dynamic `setEnabled(false)` gating
 */
export function createHardenedNetworkBackend(
  policy: WasmOsNetworkPolicy = {}
): HardenedNetBackend {
  const allowPrivate = policy.allowPrivateNetworks === true;
  const allowUdp = policy.allowUdp === true;
  const maxTcp = Math.max(1, policy.maxTcpConnections ?? DEFAULT_MAX_TCP_CONNECTIONS);
  const maxUdp = Math.max(1, policy.maxUdpSockets ?? DEFAULT_MAX_UDP_SOCKETS);
  const maxBuffered = Math.max(
    64 * 1024,
    policy.maxSocketBufferedBytes ?? DEFAULT_MAX_SOCKET_BUFFERED_BYTES
  );
  const connectTimeoutMs = Math.max(500, policy.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS);
  const idleTimeoutMs = Math.max(1_000, policy.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS);
  const maxConcurrentDns = Math.max(1, policy.maxConcurrentDns ?? DEFAULT_MAX_CONCURRENT_DNS);
  const dnsTimeoutMs = Math.max(250, policy.dnsTimeoutMs ?? DEFAULT_DNS_TIMEOUT_MS);

  const sockets = new Set<net.Socket>();
  const udpClosers = new Set<() => void>();
  const dnsQueue: Array<() => void> = [];
  // Track IPs returned by allowed hostnames when `allowedHosts` is active so subsequent
  // `connect({ host: resolvedIp, port })` calls from NetStack pass allowlist enforcement.
  const allowedResolvedIps = new Map<string, number>();

  let enabled = true;
  let closed = false;
  let inflightDns = 0;

  function pruneAllowedIps(now: number): void {
    if (allowedResolvedIps.size === 0) return;
    for (const [ip, expiresAt] of allowedResolvedIps) {
      if (expiresAt <= now) allowedResolvedIps.delete(ip);
    }
  }

  function isIpAllowedByHostPolicy(ip: string): boolean {
    if (!policy.allowedHosts || policy.allowedHosts.length === 0) {
      return !policy.blockedHosts?.some((p) => matchHostPattern(ip, p));
    }
    if (policy.blockedHosts?.some((p) => matchHostPattern(ip, p))) {
      return false;
    }
    if (policy.allowedHosts.some((p) => matchHostPattern(ip, p))) {
      return true;
    }
    const now = Date.now();
    const exp = allowedResolvedIps.get(ip);
    if (exp !== undefined && exp > now) {
      return true;
    }
    return false;
  }

  function acquireDnsSlot(): Promise<void> {
    if (inflightDns < maxConcurrentDns) {
      inflightDns++;
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      dnsQueue.push(() => {
        inflightDns++;
        resolve();
      });
    });
  }

  function releaseDnsSlot(): void {
    inflightDns = Math.max(0, inflightDns - 1);
    const next = dnsQueue.shift();
    if (next) next();
  }

  const backend: HardenedNetBackend = {
    get enabled(): boolean {
      return enabled && !closed;
    },
    get activeTcpConnections(): number {
      return sockets.size;
    },
    get activeUdpSockets(): number {
      return udpClosers.size;
    },
    setEnabled(next: boolean): void {
      enabled = next;
      if (!next) {
        for (const s of [...sockets]) {
          s.destroy(Object.assign(new Error('network disabled'), { code: 'EACCES' }));
        }
        for (const closeUdp of [...udpClosers]) {
          closeUdp();
        }
      }
    },

    connect({ host, port }, ev): NetConnection {
      if (closed || !enabled) {
        return makeDeniedConnection(ev, 'outbound network access is disabled');
      }
      if (!allowPrivate && isPrivateOrReservedIp(host)) {
        return makeDeniedConnection(
          ev,
          `connection to private/reserved address ${host}:${port} blocked by network policy`
        );
      }
      const isIpLiteral = net.isIP(host) !== 0;
      if (isIpLiteral ? !isIpAllowedByHostPolicy(host) : !isHostPermitted(host, policy)) {
        return makeDeniedConnection(
          ev,
          `connection to ${host}:${port} blocked by host network policy`
        );
      }
      if (sockets.size >= maxTcp) {
        return makeDeniedConnection(
          ev,
          `guest TCP connection limit (${maxTcp}) exceeded`
        );
      }

      const s = net.connect({ host, port, allowHalfOpen: true, noDelay: true });
      sockets.add(s);

      let done = false;
      const timer = setTimeout(() => {
        s.destroy(new Error('connect timeout'));
      }, connectTimeoutMs);
      timer.unref?.();

      s.setTimeout(idleTimeoutMs, () => {
        s.destroy(new Error('socket idle timeout'));
      });

      const clearConnectTimer = () => {
        clearTimeout(timer);
      };

      s.on('connect', () => {
        clearConnectTimer();
        if (!done) ev.onConnect();
      });
      s.on('data', (chunk: Buffer) => {
        if (done) return;
        // Copy out of Node's shared 8 KiB slab pool so small chunks cannot pin large slabs.
        const copy = new Uint8Array(chunk.byteLength);
        copy.set(chunk);
        ev.onData(copy);
      });
      s.on('end', () => {
        if (!done) ev.onEnd();
      });
      s.on('drain', () => {
        if (!done) ev.onDrain();
      });
      s.on('error', () => {
        // Handled via 'close' with `s.errored`.
      });
      s.on('close', () => {
        clearConnectTimer();
        sockets.delete(s);
        if (!done) {
          done = true;
          ev.onClose(s.errored ?? null);
        }
      });

      return {
        write(data: Uint8Array) {
          if (done) return;
          if (s.writableLength + data.byteLength > maxBuffered) {
            s.destroy(
              Object.assign(
                new Error(`TCP upload buffer exceeded ${maxBuffered} bytes`),
                { code: 'ENOBUFS' }
              )
            );
            return;
          }
          s.write(data);
        },
        end() {
          if (!done) s.end();
        },
        destroy() {
          done = true;
          clearConnectTimer();
          sockets.delete(s);
          s.destroy();
        },
        pause() {
          s.pause();
        },
        resume() {
          s.resume();
        },
        get buffered() {
          return s.writableLength;
        },
      };
    },

    async lookup(name: string): Promise<string[]> {
      if (closed || !enabled) {
        throw Object.assign(new Error('outbound network access is disabled'), { code: 'EACCES' });
      }
      if (!isHostPermitted(name, policy)) {
        throw Object.assign(new Error(`DNS lookup for ${name} blocked by host network policy`), {
          code: 'EACCES',
        });
      }

      await acquireDnsSlot();
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        if (closed || !enabled) {
          throw Object.assign(new Error('outbound network access is disabled'), { code: 'EACCES' });
        }
        const records = await Promise.race([
          dns.promises.lookup(name, { family: 4, all: true }),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => {
              reject(Object.assign(new Error(`DNS lookup timed out for ${name}`), { code: 'ETIMEOUT' }));
            }, dnsTimeoutMs);
            timer.unref?.();
          }),
        ]);
        const ips = records
          .map((r) => r.address)
          .filter((ip) => allowPrivate || !isPrivateOrReservedIp(ip));
        if (records.length > 0 && ips.length === 0) {
          throw Object.assign(
            new Error(`DNS lookup for ${name} resolved only to private/reserved addresses`),
            { code: 'EACCES' }
          );
        }
        if (policy.allowedHosts && policy.allowedHosts.length > 0 && ips.length > 0) {
          const now = Date.now();
          pruneAllowedIps(now);
          const expiresAt = now + 5 * 60 * 1000;
          for (const ip of ips) {
            allowedResolvedIps.set(ip, expiresAt);
          }
        }
        return ips;
      } finally {
        if (timer !== undefined) clearTimeout(timer);
        releaseDnsSlot();
      }
    },

    close(): void {
      closed = true;
      for (const s of [...sockets]) {
        s.destroy();
      }
      sockets.clear();
      for (const closeUdp of [...udpClosers]) {
        closeUdp();
      }
      udpClosers.clear();
      allowedResolvedIps.clear();
    },
  };

  if (allowUdp) {
    backend.udp = ({ host, port }, ev) => {
      if (
        closed ||
        !enabled ||
        (!allowPrivate && isPrivateOrReservedIp(host)) ||
        (net.isIP(host) !== 0 ? !isIpAllowedByHostPolicy(host) : !isHostPermitted(host, policy)) ||
        udpClosers.size >= maxUdp
      ) {
        let done = false;
        const err = Object.assign(new Error(`UDP flow to ${host}:${port} denied`), {
          code: 'EACCES',
        });
        queueMicrotask(() => {
          if (!done) {
            done = true;
            ev.onClose(err);
          }
        });
        return {
          send() {},
          close() {
            done = true;
          },
        };
      }

      const sock = dgram.createSocket('udp4');
      sock.unref();
      let done = false;
      let connected = false;
      const queued: Uint8Array[] = [];

      const closeSocket = () => {
        if (done) return;
        done = true;
        udpClosers.delete(closeSocket);
        try {
          sock.close();
        } catch {
          // ignore
        }
      };
      const fail = (err: Error) => {
        if (done) return;
        closeSocket();
        ev.onClose(err);
      };
      const sendNow = (data: Uint8Array) => {
        try {
          sock.send(data);
        } catch (err) {
          fail(err instanceof Error ? err : new Error(String(err)));
        }
      };

      udpClosers.add(closeSocket);
      sock.on('message', (msg: Buffer) => {
        if (done) return;
        const copy = new Uint8Array(msg.byteLength);
        copy.set(msg);
        ev.onMessage(copy);
      });
      sock.on('error', fail);

      try {
        sock.connect(port, host, () => {
          connected = true;
          for (const pkt of queued.splice(0)) {
            if (!done) sendNow(pkt);
          }
        });
      } catch (err) {
        fail(err instanceof Error ? err : new Error(String(err)));
      }

      return {
        send(data: Uint8Array) {
          if (done) return;
          if (connected) {
            sendNow(data);
          } else if (queued.length < MAX_UDP_QUEUE) {
            queued.push(data.slice());
          }
        },
        close: closeSocket,
      };
    };
  }

  return backend;
}
