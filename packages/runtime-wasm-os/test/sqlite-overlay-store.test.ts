import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  F_DISCARD,
  F_FLUSH,
  F_WRITE_ZEROES,
  FileDisk,
  bundledBoot,
  bundledKernelUrl,
  createKernel,
  loadKernelModule,
  readKwsparse,
} from '@nanocell/unkernel';
import {
  COMPACT_DISK_BLOCK_SIZE,
  SqliteCowDisk,
  SqliteOverlayStore,
  isSqliteFile,
  openCompactDataDisk,
  seedCompactDataDisk,
} from '../src/index.js';

const supportsOs =
  Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10) >= 24 &&
  'Suspending' in WebAssembly;

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'nanocell-wasm-os-disk-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
});

let cachedTemplatePromise: Promise<{ kernel: WebAssembly.Module; template: Uint8Array }> | null =
  null;

function getBundledTemplate(): Promise<{ kernel: WebAssembly.Module; template: Uint8Array }> {
  if (!cachedTemplatePromise) {
    cachedTemplatePromise = (async () => {
      const kernel = await loadKernelModule(bundledKernelUrl);
      const template = bundledBoot(kernel).datadisk;
      if (!template) throw new Error('Bundled unkernel datadisk template is missing');
      return { kernel, template };
    })();
  }
  return cachedTemplatePromise;
}

describe('SqliteOverlayStore & openCompactDataDisk', () => {
  it('seeds a 4 GiB logical ext4 data disk into a compact SQLite file (< 16 MiB on disk)', async () => {
    const dir = await makeTempDir();
    const diskPath = path.join(dir, 'debian-data.img');
    const { template } = await getBundledTemplate();
    const tpl = await readKwsparse(template);

    const disk = await openCompactDataDisk(diskPath, () => template);
    expect(disk).toBeInstanceOf(SqliteCowDisk);
    const cow = disk as SqliteCowDisk;

    try {
      expect(cow.size).toBe(tpl.size);
      expect(cow.size).toBe(4 * 1024 * 1024 * 1024);
      expect(cow.seeded).toBe(true);
      expect(cow.persistent).toBe(true);
      expect(cow.flags & (F_FLUSH | F_DISCARD | F_WRITE_ZEROES)).toBe(
        F_FLUSH | F_DISCARD | F_WRITE_ZEROES
      );
      expect(await isSqliteFile(diskPath)).toBe(true);

      // File size on disk stays small (~2-4 MiB) instead of allocating 4 GiB!
      const stat = await fs.stat(diskPath);
      expect(stat.size).toBeLessThan(16 * 1024 * 1024);

      // Spot-check seeded ext4 superblock & template blocks read back identically.
      const sampleIndices = [0, 1, Math.floor(tpl.indices.length / 2), tpl.indices.length - 1];
      for (const pos of sampleIndices) {
        const blockIdx = tpl.indices[pos]!;
        const expected = tpl.block(pos);
        const actual = new Uint8Array(COMPACT_DISK_BLOCK_SIZE);
        await cow.read(blockIdx * COMPACT_DISK_BLOCK_SIZE, [actual]);
        expect(Buffer.from(actual).equals(expected)).toBe(true);
      }

      // Unallocated high-offset region near 3.9 GiB reads back as zeros without inflating the file.
      const highBuf = new Uint8Array(COMPACT_DISK_BLOCK_SIZE);
      highBuf.fill(0xff);
      await cow.read(3_900_000_000 - (3_900_000_000 % COMPACT_DISK_BLOCK_SIZE), [highBuf]);
      expect(highBuf.every((b) => b === 0)).toBe(true);
    } finally {
      await cow.close();
    }
  });

  it('persists writes at high offsets across reopen and compresses explicit zero blocks', async () => {
    const dir = await makeTempDir();
    const diskPath = path.join(dir, 'debian-data.img');
    const { template } = await getBundledTemplate();

    const highOffset = 3 * 1024 * 1024 * 1024 + 512; // 3 GiB + 512B (unaligned)
    const payload = new TextEncoder().encode('nanocell-compact-sqlite-disk-persistence-check');
    const zeroBlockOffset = 2 * 1024 * 1024 * 1024; // 2 GiB aligned

    const first = (await openCompactDataDisk(diskPath, () => template)) as SqliteCowDisk;
    try {
      await first.write(highOffset, [payload]);
      // Explicitly write an all-zero 4 KiB block (stored as a 0-byte BLOB marker).
      await first.write(zeroBlockOffset, [new Uint8Array(COMPACT_DISK_BLOCK_SIZE)]);
      await first.flush();
    } finally {
      await first.close();
    }

    // After close(), WAL sidecars are checkpointed & cleaned up and file remains tiny.
    const files = await fs.readdir(dir);
    expect(files).toEqual(['debian-data.img']);
    const statAfterWrite = await fs.stat(diskPath);
    expect(statAfterWrite.size).toBeLessThan(16 * 1024 * 1024);

    // Reopen without invoking getTemplate() and verify data integrity.
    let templateCalled = false;
    const second = (await openCompactDataDisk(diskPath, () => {
      templateCalled = true;
      return template;
    })) as SqliteCowDisk;
    try {
      expect(templateCalled).toBe(false);
      expect(second.seeded).toBe(false);

      const readBack = new Uint8Array(payload.byteLength);
      await second.read(highOffset, [readBack]);
      expect(Buffer.from(readBack).equals(payload)).toBe(true);

      // Reading the explicit zero block must succeed and return all zeros.
      const zeroRead = new Uint8Array(COMPACT_DISK_BLOCK_SIZE);
      zeroRead.fill(0xaa);
      await second.read(zeroBlockOffset, [zeroRead]);
      expect(zeroRead.every((b) => b === 0)).toBe(true);
    } finally {
      await second.close();
    }
  });

  it('reclaims space on discard/writeZeroes via SQLite incremental_vacuum', async () => {
    const dir = await makeTempDir();
    const diskPath = path.join(dir, 'reclaim-data.img');
    const { template } = await getBundledTemplate();

    const regionOffset = 1024 * 1024 * 1024; // 1 GiB
    const regionBytes = 4 * 1024 * 1024; // 4 MiB (1024 blocks)
    const pattern = new Uint8Array(regionBytes);
    for (let i = 0; i < pattern.length; i++) {
      pattern[i] = (i * 31 + 7) & 0xff;
    }

    const disk = (await openCompactDataDisk(diskPath, () => template)) as SqliteCowDisk;
    try {
      await disk.write(regionOffset, [pattern]);
      await disk.flush();
    } finally {
      await disk.close();
    }

    const sizeAfterWrite = (await fs.stat(diskPath)).size;
    expect(sizeAfterWrite).toBeGreaterThan(regionBytes);

    const disk2 = (await openCompactDataDisk(diskPath, () => template)) as SqliteCowDisk;
    try {
      await disk2.discard(regionOffset, regionBytes);
      await disk2.flush();

      // Discarded range reads back as zeros.
      const check = new Uint8Array(COMPACT_DISK_BLOCK_SIZE);
      check.fill(1);
      await disk2.read(regionOffset, [check]);
      expect(check.every((b) => b === 0)).toBe(true);
    } finally {
      await disk2.close();
    }

    const sizeAfterDiscard = (await fs.stat(diskPath)).size;
    // Reclaiming 4 MiB of blocks should shrink the SQLite file by at least 3 MiB.
    expect(sizeAfterWrite - sizeAfterDiscard).toBeGreaterThan(3 * 1024 * 1024);
  });

  it('preserves backwards compatibility with legacy raw disk images', async () => {
    const dir = await makeTempDir();
    const rawPath = path.join(dir, 'legacy-data.img');
    const rawContent = Buffer.alloc(64 * 1024, 0);
    rawContent.write('LEGACY_RAW_EXT4_HEADER', 1024, 'ascii');
    await fs.writeFile(rawPath, rawContent);

    expect(await isSqliteFile(rawPath)).toBe(false);

    const disk = await openCompactDataDisk(rawPath, () => {
      throw new Error('should not seed over an existing legacy raw disk');
    });
    expect(disk).toBeInstanceOf(FileDisk);
    try {
      expect(disk!.size).toBe(64 * 1024);
      const out = new Uint8Array(22);
      await disk!.read(1024, [out]);
      expect(Buffer.from(out).toString('ascii')).toBe('LEGACY_RAW_EXT4_HEADER');
    } finally {
      (disk as FileDisk).close();
    }
  });

  it('handles concurrent first-boot seeding without corrupting the disk or leaking temp files', async () => {
    const dir = await makeTempDir();
    const diskPath = path.join(dir, 'race-data.img');
    const { template } = await getBundledTemplate();

    const [r1, r2] = await Promise.all([
      seedCompactDataDisk(diskPath, template),
      seedCompactDataDisk(diskPath, template),
    ]);
    expect(r1 || r2).toBe(true);

    const files = await fs.readdir(dir);
    expect(files).toEqual(['race-data.img']);

    const store = new SqliteOverlayStore(diskPath);
    try {
      const meta = await store.readMeta();
      expect(meta.initialized).toBe(true);
      expect(meta.size).toBe(4 * 1024 * 1024 * 1024);
    } finally {
      await store.close();
    }
  });

  it.runIf(supportsOs)(
    'mounts the compact SQLite ext4 disk inside real Wasm-Linux and persists files across reboots',
    async () => {
      const dir = await makeTempDir();
      const diskPath = path.join(dir, 'guest-data.img');
      const { kernel, template } = await getBundledTemplate();

      // Boot #1: mount ext4 data disk, write a marker file, sync, unmount, and close.
      const disk1 = (await openCompactDataDisk(diskPath, () => template)) as SqliteCowDisk;
      const vm1 = await createKernel({
        kernel,
        disks: [disk1],
        memoryMiB: 128,
        cpus: 1,
        jit: true,
        display: false,
        sound: false,
        soundIn: false,
        camera: false,
      });
      try {
        const res1 = await vm1.exec(
          '/bin/sh',
          [
            '-c',
            [
              'set -e',
              'mkdir -p /mnt/persist',
              'dev=$(ls /dev/vda /dev/wda /dev/sda 2>/dev/null | head -n 1)',
              'test -n "$dev"',
              'mount -t ext4 "$dev" /mnt/persist',
              'echo "survived-reboot" > /mnt/persist/marker.txt',
              'sync',
              'umount /mnt/persist',
            ].join('\n'),
          ],
          { cwd: '/', user: 'root' }
        );
        expect(res1.exitCode).toBe(0);
      } finally {
        await vm1.stop({ code: 0, reason: 'test boot 1 done' });
        await disk1.close();
      }

      // Disk file on host remains compact (< 16 MiB) even after Linux ext4 mount + writes!
      const stat = await fs.stat(diskPath);
      expect(stat.size).toBeLessThan(16 * 1024 * 1024);

      // Boot #2: attach the same compact SQLite file and verify the marker file survived.
      const disk2 = (await openCompactDataDisk(diskPath, () => template)) as SqliteCowDisk;
      const vm2 = await createKernel({
        kernel,
        disks: [disk2],
        memoryMiB: 128,
        cpus: 1,
        jit: true,
        display: false,
        sound: false,
        soundIn: false,
        camera: false,
      });
      try {
        const res2 = await vm2.exec(
          '/bin/sh',
          [
            '-c',
            [
              'set -e',
              'mkdir -p /mnt/persist',
              'dev=$(ls /dev/vda /dev/wda /dev/sda 2>/dev/null | head -n 1)',
              'mount -t ext4 "$dev" /mnt/persist',
              'cat /mnt/persist/marker.txt',
              'umount /mnt/persist',
            ].join('\n'),
          ],
          { cwd: '/', user: 'root' }
        );
        expect(res2.exitCode).toBe(0);
        expect(res2.stdout.trim()).toBe('survived-reboot');
      } finally {
        await vm2.stop({ code: 0, reason: 'test boot 2 done' });
        await disk2.close();
      }
    },
    60_000
  );
});
