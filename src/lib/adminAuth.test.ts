// @vitest-environment jsdom
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { isMasterAdmin } from './adminAuth';

describe('Admin Authorization & Single Administrator Account Security', () => {
  const originalEnvMaster = process.env.MASTER_ADMIN_EMAIL;

  beforeEach(() => {
    localStorage.clear();
    delete process.env.MASTER_ADMIN_EMAIL;
  });

  afterEach(() => {
    if (originalEnvMaster === undefined) {
      delete process.env.MASTER_ADMIN_EMAIL;
    } else {
      process.env.MASTER_ADMIN_EMAIL = originalEnvMaster;
    }
  });

  it('identifies the instance owner flagged with isMaster: true as administrator', () => {
    expect(isMasterAdmin({ username: 'admin', isMaster: true })).toBe(true);
  });

  it('supports optional MASTER_ADMIN_EMAIL environment variable override', () => {
    process.env.MASTER_ADMIN_EMAIL = 'owner@corp.local';
    expect(isMasterAdmin({ email: 'owner@corp.local' })).toBe(true);
    expect(isMasterAdmin({ email: 'OWNER@CORP.LOCAL ' })).toBe(true);
    expect(isMasterAdmin({ username: 'owner' })).toBe(true);
    expect(isMasterAdmin({ email: 'other@corp.local' })).toBe(false);
  });

  it('rejects non-master accounts when no isMaster flag or env override matches', () => {
    expect(isMasterAdmin({ email: 'auditor@sieve.internal' })).toBe(false);
    expect(isMasterAdmin({ email: 'admin@acme.corp' })).toBe(false);
    expect(isMasterAdmin(null)).toBe(false);
    expect(isMasterAdmin({})).toBe(false);
  });
});
