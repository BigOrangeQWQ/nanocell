import { describe, expect, it } from 'vitest';
import { SqliteVfs } from '@nanocell/vfs';
import {
  HandleTable,
  HostByteSink,
  ManagedDescriptor,
  MemoryAuditLog,
  PolicyVfs,
  alignUtf8Boundary,
  toSafeOffset,
} from '../src/index.js';

describe('Security & Edge Case Hardening (#1, #2, #6, #9)', () => {
  it('#6 blocks leaf symlink, intermediate dir symlink, and dangling symlink write escapes in PolicyVfs', () => {
    const vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    try {
      vfs.mkdir('/secrets', { recursive: true });
      vfs.writeFile('/secrets/api.key', 'SUPER_SECRET');
      vfs.mkdir('/readonly', { recursive: true });
      vfs.writeFile('/readonly/config.json', '{"ok":true}');
      vfs.mkdir('/public', { recursive: true });

      const policy = new PolicyVfs(vfs, {
        rules: [
          { prefix: '/secrets', access: 'deny' },
          { prefix: '/readonly', access: 'ro' },
        ],
        onAudit: audit.sink,
      });

      // Attack 1: Leaf symlink inside /public pointing to /secrets/api.key
      policy.symlink('/secrets/api.key', '/public/leaf-escape');
      expect(() => policy.readFile('/public/leaf-escape')).toThrowError(/EACCES/);
      expect(() => policy.stat('/public/leaf-escape')).toThrowError(/EACCES/);
      expect(policy.exists('/public/leaf-escape')).toBe(false);

      // Attack 2: Intermediate directory symlink /public/dir-escape -> /secrets
      policy.symlink('/secrets', '/public/dir-escape');
      expect(() => policy.readFile('/public/dir-escape/api.key')).toThrowError(/EACCES/);
      expect(() => policy.readdir('/public/dir-escape')).toThrowError(/EACCES/);

      // Attack 3: Dangling symlink write escape into /readonly/pwn.txt
      policy.symlink('/readonly/pwn.txt', '/public/dangling-write');
      expect(() => policy.writeFile('/public/dangling-write', 'pwned')).toThrowError(/EROFS/);
      expect(vfs.exists('/readonly/pwn.txt')).toBe(false);

      // Attack 4: Relative symlink traversal
      policy.symlink('../secrets/api.key', '/public/rel-escape');
      expect(() => policy.readTextFile('/public/rel-escape')).toThrowError(/EACCES/);

      // Attack 5: Hardlink from /secrets into /public
      expect(() => policy.link('/secrets/api.key', '/public/hard-escape')).toThrowError(/EACCES/);

      expect(audit.byKind('fs.denied').length).toBeGreaterThanOrEqual(6);
    } finally {
      vfs.close();
    }
  });

  it('#1 ManagedDescriptor preserves open-unlink and rename-while-open semantics via inode handles', async () => {
    const vfs = new SqliteVfs();
    const table = new HandleTable();
    const root = new ManagedDescriptor(vfs, '/', table);

    try {
      vfs.writeFile('/doc.txt', 'hello');
      const desc = await root.openAt({ symlinkFollow: true }, 'doc.txt', {}, { read: true, write: true });
      expect(desc.ino).not.toBeNull();

      // Unlink /doc.txt and create a brand new file with the same name
      await root.unlinkFileAt('doc.txt');
      vfs.writeFile('/doc.txt', 'DIFFERENT_FILE');

      // Original open descriptor STILL reads its own unlinked inode ("hello")!
      const [stream, future] = desc.readViaStream(0n);
      const chunks: Uint8Array[] = [];
      for await (const c of stream as AsyncIterable<Uint8Array>) chunks.push(c);
      expect(await future).toEqual({ tag: 'ok', val: undefined });
      expect(new TextDecoder().decode(Buffer.concat(chunks))).toBe('hello');

      // stat() on unlinked open descriptor still works and reports linkCount === 0n
      const st = await desc.stat();
      expect(st.linkCount).toBe(0n);
      expect(st.size).toBe(5n);

      desc.close();
      await table.disposeAll();
    } finally {
      vfs.close();
    }
  });

  it('#2 rejects negative or >MAX_SAFE_INTEGER u64 offsets cleanly', async () => {
    expect(() => toSafeOffset(-1n)).toThrowError(/negative offset/);
    expect(() => toSafeOffset(1n << 62n)).toThrowError(/safe integer/);

    const vfs = new SqliteVfs();
    const table = new HandleTable();
    const root = new ManagedDescriptor(vfs, '/', table);
    try {
      vfs.writeFile('/f.txt', 'abc');
      const desc = await root.openAt({ symlinkFollow: true }, 'f.txt', {}, { read: true, write: true });
      await expect(desc.setSize(1n << 62n)).rejects.toMatchObject({ payload: { tag: 'file-too-large' } });
      desc.close();
      await table.disposeAll();
    } finally {
      vfs.close();
    }
  });

  it('#9 aligns UTF-8 truncation boundary so CJK / Emoji characters are never split into U+FFFD', async () => {
    // "你好世界" = 12 bytes (3 bytes each); cutting at 7 bytes must align cleanly to 6 bytes ("你好")
    const sample = new TextEncoder().encode('你好世界🚀');
    expect(alignUtf8Boundary(sample, 7)).toBe(6);
    expect(alignUtf8Boundary(sample, 14)).toBe(12); // 🚀 is 4 bytes at [12..16)

    const sink = new HostByteSink({ name: 'stdout', maxBytes: 7 });
    const p = sink.writeViaStream({
      async *[Symbol.asyncIterator]() {
        yield sample;
      },
    });
    await p;
    expect(sink.truncated).toBe(true);
    expect(sink.getText()).toBe('你好');
    expect(sink.getText()).not.toContain('\uFFFD');
  });
});
