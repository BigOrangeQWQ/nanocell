import { describe, expect, it } from 'vitest';
import { SqliteVfs } from '@nanocell/vfs';
import { MemoryAuditLog, PolicyVfs } from '../src/index.js';

describe('Security & PolicyVfs Symlink Escape Hardening', () => {
  it('blocks leaf symlink, intermediate dir symlink, and dangling symlink write escapes in PolicyVfs', () => {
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

      // Attack 6: Hardlink from /readonly into /public must be rejected (prevents ro -> rw escalation)
      expect(() => policy.link('/readonly/config.json', '/public/ro-hardlink')).toThrowError(/EROFS/);

      // Attack 7: Intermediate deny symlink hop (/public/hop -> /secrets/link -> /public/ok)
      vfs.writeFile('/public/ok.txt', 'ok');
      vfs.symlink('/public/ok.txt', '/secrets/bounce');
      policy.symlink('/secrets/bounce', '/public/hop');
      expect(() => policy.readFile('/public/hop')).toThrowError(/EACCES/);

      // Attack 8: Renaming/deleting a writable parent dir containing a denied/ro subpath must be blocked
      vfs.mkdir('/public/box/hidden', { recursive: true });
      vfs.writeFile('/public/box/hidden/key.txt', 'SECRET');
      const subtreePolicy = new PolicyVfs(vfs, {
        rules: [
          { prefix: '/public/box/hidden', access: 'deny' },
          { prefix: '/readonly', access: 'ro' },
        ],
        onAudit: audit.sink,
      });
      expect(() => subtreePolicy.rename('/public/box', '/public/moved')).toThrowError(/EACCES/);
      expect(() => subtreePolicy.rm('/public/box', { recursive: true })).toThrowError(/EACCES/);
      expect(() => subtreePolicy.rmdir('/public/box', { recursive: true })).toThrowError(/EACCES/);
      expect(vfs.readTextFile('/public/box/hidden/key.txt')).toBe('SECRET');

      // Attack 9: Recursive mkdir/writeFile creating missing ancestors inside an ro parent
      const nestedRwPolicy = new PolicyVfs(vfs, {
        rules: [
          { prefix: '/readonly', access: 'ro' },
          { prefix: '/readonly/missing/sub', access: 'rw' },
        ],
        onAudit: audit.sink,
      });
      expect(() => nestedRwPolicy.mkdir('/readonly/missing/sub', { recursive: true })).toThrowError(/EROFS/);
      expect(() =>
        nestedRwPolicy.writeFile('/readonly/missing/sub/file.txt', 'x', { recursive: true })
      ).toThrowError(/EROFS/);

      // Attack 10: Inode ref-counting & fail-closed untracked inode checks
      const ino1 = policy.openInode('/readonly/config.json', true);
      const ino2 = policy.openInode('/readonly/config.json', true);
      expect(ino1).toBe(ino2);
      policy.closeInode(ino1);
      expect(() => policy.writeInodeAt(ino2, 0, new Uint8Array([65]))).toThrowError(/EROFS/);
      policy.closeInode(ino2);
      expect(() => policy.writeInodeAt(ino2, 0, new Uint8Array([65]))).toThrowError(/EBADF/);
      expect(() => policy.readInodeAt(999999, 0, 10)).toThrowError(/EBADF/);

      expect(audit.byKind('fs.denied').length).toBeGreaterThanOrEqual(6);
    } finally {
      vfs.close();
    }
  });

  it('refcounts PolicyVfs inode access so closing one handle never drops ro enforcement on another open handle', () => {
    const vfs = new SqliteVfs();
    try {
      vfs.mkdir('/readonly', { recursive: true });
      vfs.writeFile('/readonly/spec.txt', 'immutable');
      const policy = new PolicyVfs(vfs, {
        rules: [{ prefix: '/readonly', access: 'ro' }],
      });

      const ino1 = policy.openInode('/readonly/spec.txt', true);
      const ino2 = policy.openInode('/readonly/spec.txt', true);
      expect(ino1).toBe(ino2);

      // Closing the first handle must NOT clear the read-only guard while ino2 is still open
      policy.closeInode(ino1);
      expect(() =>
        policy.writeInodeAt(ino2, 0, new TextEncoder().encode('hacked'))
      ).toThrowError(/EROFS/);
      expect(() =>
        policy.appendInode(ino2, new TextEncoder().encode('hacked'))
      ).toThrowError(/EROFS/);

      policy.closeInode(ino2);
      expect(vfs.readTextFile('/readonly/spec.txt')).toBe('immutable');
    } finally {
      vfs.close();
    }
  });

  it('enforces PolicyVfs.assertAccess across rw/ro/list/deny and symlink targets without mutating VFS rev', () => {
    const vfs = new SqliteVfs();
    try {
      vfs.mkdir('/rw', { recursive: true });
      vfs.writeFile('/rw/ok.txt', 'ok');
      vfs.mkdir('/ro', { recursive: true });
      vfs.writeFile('/ro/spec.txt', 'ro');
      vfs.mkdir('/list', { recursive: true });
      vfs.writeFile('/list/item.txt', 'hidden');
      vfs.mkdir('/deny', { recursive: true });
      vfs.writeFile('/deny/secret.txt', 'secret');
      vfs.symlink('/ro/spec.txt', '/rw/link-to-ro');

      const policy = new PolicyVfs(vfs, {
        rules: [
          { prefix: '/ro', access: 'ro' },
          { prefix: '/list', access: 'list' },
          { prefix: '/deny', access: 'deny' },
        ],
      });

      const revBefore = vfs.getRev();
      expect(() => policy.assertAccess('/rw/ok.txt', 'read')).not.toThrow();
      expect(() => policy.assertAccess('/rw/ok.txt', 'write')).not.toThrow();
      expect(() => policy.assertAccess('/ro/spec.txt', 'read')).not.toThrow();
      expect(() => policy.assertAccess('/ro/spec.txt', 'write')).toThrowError(/EROFS/);
      expect(() => policy.assertAccess('/rw/link-to-ro', 'write')).toThrowError(/EROFS/);
      expect(() => policy.assertAccess('/list/item.txt', 'read')).toThrowError(/EACCES/);
      expect(() => policy.assertAccess('/list/item.txt', 'write')).toThrowError(/EROFS/);
      expect(() => policy.assertAccess('/deny/secret.txt', 'read')).toThrowError(/EACCES/);
      expect(vfs.getRev()).toBe(revBefore);

      // Opening the same inode via a rw path and a ro symlink keeps least-privilege (non-writable)
      vfs.symlink('/rw/ok.txt', '/ro/link-to-rw');
      const h1 = policy.openInode('/rw/ok.txt', true);
      const h2 = policy.openInode('/ro/link-to-rw', true);
      expect(h1).toBe(h2);
      policy.closeInode(h1);
      expect(() =>
        policy.writeInodeAt(h2, 0, new TextEncoder().encode('nope'))
      ).toThrowError(/EROFS/);
      policy.closeInode(h2);
    } finally {
      vfs.close();
    }
  });
});
