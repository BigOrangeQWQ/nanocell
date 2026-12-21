import { describe, expect, it } from 'vitest';
import { VirtualDeviceRegistry } from '../src/index.js';

describe('@nanocell/wasi-host VirtualDeviceRegistry (custom devfs)', () => {
  it('registers custom virtual devices and lists virtual subdirectories', () => {
    const devfs = new VirtualDeviceRegistry();
    devfs.register('/dev/custom', {
      open: () => ({ type: 'character-device', read: () => new TextEncoder().encode('ok') }),
    });
    devfs.register('/dev/net/status', {
      type: 'regular-file',
      open: () => ({ type: 'regular-file', read: () => new TextEncoder().encode('up') }),
    });

    expect(devfs.has('/dev/custom')).toBe(true);
    expect(devfs.isDirectory('/dev')).toBe(true);
    expect(devfs.isDirectory('/dev/net')).toBe(true);
    expect(devfs.listDirectory('/dev')).toEqual([
      { name: 'custom', type: 'character-device' },
      { name: 'net', type: 'directory' },
    ]);
    expect(devfs.listDirectory('/dev/net')).toEqual([
      { name: 'status', type: 'regular-file' },
    ]);
  });

  it('isolates child overlays so per-child devices never leak to parent registry', () => {
    const parent = new VirtualDeviceRegistry();
    parent.register('/dev/parent', {
      open: () => ({ type: 'character-device', read: () => new Uint8Array(0) }),
    });

    const child = parent.createChildOverlay();
    child.register('/dev/fd/63', {
      type: 'fifo',
      open: () => ({ type: 'fifo', read: () => new Uint8Array(0) }),
    });

    expect(child.has('/dev/parent')).toBe(true);
    expect(child.has('/dev/fd/63')).toBe(true);
    expect(parent.has('/dev/fd/63')).toBe(false);
    expect(child.listDirectory('/dev/fd').map((e) => e.name)).toContain('63');
    expect(parent.listDirectory('/dev/fd')).toEqual([]);
  });
});
