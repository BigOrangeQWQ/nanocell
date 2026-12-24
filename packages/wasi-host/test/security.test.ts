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
});
