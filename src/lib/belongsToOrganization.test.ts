import { describe, it, expect } from 'vitest';
import { belongsToOrganization } from '../../server';

describe('belongsToOrganization', () => {
  const domains = ['example.com', 'test.org'];

  it('should return false if no domains are provided', () => {
    expect(belongsToOrganization({ email: 'user@example.com' }, [])).toBe(false);
  });

  it('should match exact email domain', () => {
    expect(belongsToOrganization({ email: 'user@example.com' }, domains)).toBe(true);
  });

  it('should match exact username domain', () => {
    expect(belongsToOrganization({ username: 'user@test.org' }, domains)).toBe(true);
  });

  it('should match URL exactly', () => {
    expect(belongsToOrganization({ url: 'example.com' }, domains)).toBe(true);
  });

  it('should match URL with http/https and www', () => {
    expect(belongsToOrganization({ url: 'https://www.example.com' }, domains)).toBe(true);
    expect(belongsToOrganization({ url: 'http://example.com' }, domains)).toBe(true);
  });

  it('should match URL with path and port', () => {
    expect(belongsToOrganization({ url: 'https://example.com:8080/path?query=1' }, domains)).toBe(true);
  });

  it('should match URL with subdomain', () => {
    expect(belongsToOrganization({ url: 'https://sub.example.com/login' }, domains)).toBe(true);
  });

  it('should not match email or username domain with subdomain', () => {
    expect(belongsToOrganization({ email: 'user@sub.example.com' }, domains)).toBe(false);
    expect(belongsToOrganization({ username: 'user@sub.test.org' }, domains)).toBe(false);
  });

  it('should return false if domain is empty or whitespace', () => {
    expect(belongsToOrganization({ email: 'user@example.com' }, [' ', ''])).toBe(false);
  });

  it('should return false for completely unrelated domains', () => {
    expect(belongsToOrganization({ email: 'user@other.com', url: 'https://other.com' }, domains)).toBe(false);
  });

  it('should handle missing cred fields gracefully', () => {
    expect(belongsToOrganization({}, domains)).toBe(false);
    expect(belongsToOrganization({ username: null as any, email: null as any, url: null as any }, domains)).toBe(false);
  });

  it('should handle partial matches correctly (e.g. notexampample.com)', () => {
    expect(belongsToOrganization({ url: 'https://myexample.com' }, domains)).toBe(false);
    expect(belongsToOrganization({ email: 'user@myexample.com' }, domains)).toBe(false);
  });

  it('should be case insensitive', () => {
    expect(belongsToOrganization({ email: 'User@Example.Com' }, ['EXamPle.com'])).toBe(true);
    expect(belongsToOrganization({ url: 'HTTPS://EXAMPLE.COM' }, ['example.com'])).toBe(true);
  });

  it('should match when email/username is exactly the domain', () => {
    expect(belongsToOrganization({ email: 'example.com' }, domains)).toBe(true);
    expect(belongsToOrganization({ username: 'test.org' }, domains)).toBe(true);
  });
});
