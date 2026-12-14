import { describe, it, expect, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { writeDbToDiskAtomic, resetDbCacheForTests } from '../../server/db';

describe('Database File Permissions (POSIX 0o600 / 0o700)', () => {
  const originalDbPath = process.env.SIEVE_DB_PATH;
  let tempDir: string | null = null;

  afterEach(async () => {
    resetDbCacheForTests();
    if (originalDbPath === undefined) {
      delete process.env.SIEVE_DB_PATH;
    } else {
      process.env.SIEVE_DB_PATH = originalDbPath;
    }
    if (tempDir) {
      await fs.promises.rm(tempDir, { recursive: true, force: true }).catch(() => {});
      tempDir = null;
    }
  });

  it('writes sieve_db.json and sieve_db.json.bak with owner-only 0o600 permissions', async () => {
    if (process.platform === 'win32') return;

    tempDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'sieve-perm-test-'));
    const dbDir = path.join(tempDir, 'secure_data');
    const dbPath = path.join(dbDir, 'sieve_db.json');
    const bakPath = `${dbPath}.bak`;
    process.env.SIEVE_DB_PATH = dbPath;
    resetDbCacheForTests();

    await writeDbToDiskAtomic({ version: 1, users: [] });
    await writeDbToDiskAtomic({ version: 2, users: [] });

    const dirStat = await fs.promises.stat(dbDir);
    const dbStat = await fs.promises.stat(dbPath);
    const bakStat = await fs.promises.stat(bakPath);

    expect(dirStat.mode & 0o077).toBe(0);
    expect(dbStat.mode & 0o777).toBe(0o600);
    expect(bakStat.mode & 0o777).toBe(0o600);
  });
});
