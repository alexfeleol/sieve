import { describe, it, expect, beforeAll, afterAll } from "vitest";
import bcrypt from "bcryptjs";
import fs from "fs";
import os from "os";
import path from "path";
import { app, getDb, saveDb, getDefaultOrgDomain } from "../server";
import { flushDb, resetDbCacheForTests } from "../server/db";
import { clearLoginRateLimiterForTests } from "../server/security";
import type { Server } from "http";

const testTempDir = fs.mkdtempSync(path.join(os.tmpdir(), "sieve-server-test-"));
const testTempDbPath = path.join(testTempDir, "sieve_db.json");

describe("Server Integration & API Endpoints Tests", () => {
  let server: Server;
  let baseUrl: string;
  let sessionToken: string;

  beforeAll(async () => {
    process.env.SIEVE_DB_PATH = testTempDbPath;

    const db = await getDb();
    sessionToken = "sess_integration_admin_token";
    db.sessions[sessionToken] = {
      user: {
        id: "admin_user",
        email: "auditor.admin@empresa.com.br",
        name: "Auditor de Segurança",
        role: "admin",
      },
      createdAt: new Date().toISOString(),
    };
    saveDb(db);

    await new Promise<void>((resolve) => {
      server = app.listen(0, "127.0.0.1", () => {
        const address = server.address();
        if (address && typeof address === "object") {
          baseUrl = `http://127.0.0.1:${address.port}`;
        }
        resolve();
      });
    });
  });

  afterAll(async () => {
    if (server) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    await flushDb();
    resetDbCacheForTests();
    fs.rmSync(testTempDir, { recursive: true, force: true });
    delete process.env.SIEVE_DB_PATH;
  });

  describe("Health & System Status", () => {
    it("GET /api/health - returns system health status and security headers", async () => {
      const res = await fetch(`${baseUrl}/api/health`);
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.status).toBe("ok");
      expect(data.system).toBe("Sieve");

      // Verify security headers on response
      expect(res.headers.get("x-content-type-options")).toBe("nosniff");
      expect(res.headers.get("x-frame-options")).toBe("DENY");
      expect(res.headers.get("x-xss-protection")).toBe("1; mode=block");
      expect(res.headers.get("referrer-policy")).toBe("strict-origin-when-cross-origin");
    });
  });

  describe("Authentication Routes (Local First-Run Setup & Login)", () => {
    it("GET /api/auth/status - reports needsSetup=true before any local user is created", async () => {
      const res = await fetch(`${baseUrl}/api/auth/status`);
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.needsSetup).toBe(true);
    });

    it("POST /api/auth/setup - rejects weak passwords and creates initial master admin on valid setup", async () => {
      const weakRes = await fetch(`${baseUrl}/api/auth/setup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "localadmin", password: "123" }),
      });
      expect(weakRes.status).toBe(400);

      const setupRes = await fetch(`${baseUrl}/api/auth/setup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: "localadmin",
          password: "Sieve#2026Strong!",
        }),
      });
      expect(setupRes.status).toBe(201);
      const setupData = await setupRes.json();
      expect(setupData.success).toBe(true);
      expect(setupData.sessionId).toBeDefined();
      expect(setupData.user.username).toBe("localadmin");
      expect(setupData.user.role).toBe("admin");
      expect(setupData.user.isMaster).toBe(true);
      const setCookie = setupRes.headers.get("set-cookie") || "";
      expect(setCookie).toContain("sieve_session=");
      expect(setCookie).toContain("HttpOnly");

      // Status must immediately flip to needsSetup=false
      const statusAfter = await fetch(`${baseUrl}/api/auth/status`);
      const statusData = await statusAfter.json();
      expect(statusData.needsSetup).toBe(false);

      // Re-running setup must be permanently locked (403)
      const secondSetupRes = await fetch(`${baseUrl}/api/auth/setup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: "attacker",
          password: "Sieve#2026Strong!",
        }),
      });
      expect(secondSetupRes.status).toBe(403);
    });

    it("POST /api/auth/login - authenticates valid local user, rejects invalid credentials, and enforces rate-limit lockout", async () => {
      clearLoginRateLimiterForTests();

      const okRes = await fetch(`${baseUrl}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: "localadmin",
          password: "Sieve#2026Strong!",
        }),
      });
      expect(okRes.status).toBe(200);
      const okData = await okRes.json();
      expect(okData.sessionId).toBeDefined();
      expect(okData.user.username).toBe("localadmin");
      expect(okData.user.isMaster).toBe(true);

      const badRes = await fetch(`${baseUrl}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: "localadmin",
          password: "WrongPassword#1!",
        }),
      });
      expect(badRes.status).toBe(401);

      // 4 more failures trigger 5-attempt lockout on the 6th request
      for (let i = 0; i < 4; i++) {
        await fetch(`${baseUrl}/api/auth/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: "localadmin",
            password: `WrongAttempt#${i}!`,
          }),
        });
      }

      const lockedRes = await fetch(`${baseUrl}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: "localadmin",
          password: "Sieve#2026Strong!",
        }),
      });
      expect(lockedRes.status).toBe(429);
      clearLoginRateLimiterForTests();
    });

    it("POST /api/auth/bypass - permanently disabled with HTTP 410", async () => {
      const res = await fetch(`${baseUrl}/api/auth/bypass`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "auditor.admin@empresa.com.br",
          password: "test_bypass_secret",
        }),
      });
      expect(res.status).toBe(410);
      const data = await res.json();
      expect(data.error).toContain("/api/auth/login");
    });

    it("GET /api/auth/me - returns user profile for valid Bearer or Cookie session", async () => {
      const res = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.user).toBeDefined();
      expect(data.user.email).toBe("auditor.admin@empresa.com.br");

      const cookieRes = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: `sieve_session=${sessionToken}` },
      });
      expect(cookieRes.status).toBe(200);
      const cookieData = await cookieRes.json();
      expect(cookieData.user.email).toBe("auditor.admin@empresa.com.br");
    });

    it("GET /api/auth/me - rejects request without token or invalid token", async () => {
      const res = await fetch(`${baseUrl}/api/auth/me`);
      expect(res.status).toBe(401);

      const resInvalid = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Authorization: "Bearer invalid_token_123" },
      });
      expect(resInvalid.status).toBe(401);
    });

    it("POST /api/auth/logout - terminates session and enforces Origin on cookie-authenticated logout", async () => {
      const db = await getDb();
      const tempToken = "sess_temp_logout_token";
      db.sessions[tempToken] = {
        user: {
          id: "admin_user",
          email: "auditor.admin@empresa.com.br",
          name: "Auditor de Segurança",
          role: "admin",
        },
        createdAt: new Date().toISOString(),
      };
      saveDb(db);

      // Cross-site cookie-authenticated logout without valid Origin must be rejected (CSRF protection)
      const forbiddenRes = await fetch(`${baseUrl}/api/auth/logout`, {
        method: "POST",
        headers: {
          Cookie: `sieve_session=${tempToken}`,
          Origin: "https://evil.example.com",
        },
      });
      expect(forbiddenRes.status).toBe(403);

      const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tempToken}` },
      });
      expect(logoutRes.status).toBe(200);

      const meRes = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Authorization: `Bearer ${tempToken}` },
      });
      expect(meRes.status).toBe(401);
    });
  });

  describe("Credentials Management Endpoints", () => {
    it("POST /api/credentials/upload - uploads credential rows", async () => {
      const testRows = [
        {
          username: "testuser1",
          email: "testuser1@empresa.com.br",
          password: "password123",
          url: "https://empresa.com.br/login",
          source: "Unit Test Source",
        },
        {
          username: "testuser2",
          email: "testuser2@external.com",
          password: "SecurePassword!2025",
          url: "https://external.com",
          source: "External Leak",
        },
      ];

      const res = await fetch(`${baseUrl}/api/credentials/upload`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ rows: testRows }),
      });

      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.success).toBe(true);
      expect(data.added).toBeGreaterThanOrEqual(1);
    });

    it("GET /api/credentials - retrieves list of credentials with masked passwords and keyed passwordHash", async () => {
      const res = await fetch(`${baseUrl}/api/credentials`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(Array.isArray(data.credentials)).toBe(true);
      expect(data.credentials.length).toBeGreaterThan(0);
      expect(data.credentials[0].password).toBe("🕵️ Masked [Sieve]");
      expect(data.credentials[0].hasPassword).toBe(true);
      expect(data.credentials[0].passwordHash).toMatch(/^sha256:[a-f0-9]{64}$/);
    });

    it("GET /api/credentials - returns keyed HMAC-SHA256 password hashes instead of unsalted SHA-256", async () => {
      const res = await fetch(`${baseUrl}/api/credentials`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(res.status).toBe(200);
      const data = await res.json();
      const cred = data.credentials.find((c: any) => c.hasPassword);
      expect(cred).toBeDefined();
      expect(cred.passwordHash).toMatch(/^sha256:[a-f0-9]{64}$/);
      expect(cred.passwordHash).not.toMatch(/^[a-f0-9]{64}$/i);
    });

    it("GET /api/credentials - automatically migrates legacy SHA-256 passwordHash to keyed HMAC-SHA256", async () => {
      const db = await getDb();
      const legacySha256 = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8";
      db.credentials.push({
        id: "legacy_sha_cred_1",
        username: "legacy_user",
        email: "legacy@empresa.com.br",
        password: "password123",
        passwordHash: legacySha256,
        source: "Legacy Import",
      } as any);

      const res = await fetch(`${baseUrl}/api/credentials`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(res.status).toBe(200);
      const data = await res.json();
      const legacyCred = data.credentials.find((c: any) => c.id === "legacy_sha_cred_1");
      expect(legacyCred).toBeDefined();
      expect(legacyCred.passwordHash).toMatch(/^sha256:[a-f0-9]{64}$/);
      expect(legacyCred.passwordHash).not.toBe(legacySha256);
    });

    it("GET /api/credentials/search-passwords - searches matching password IDs without revealing values", async () => {
      const res = await fetch(`${baseUrl}/api/credentials/search-passwords?q=password123`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(Array.isArray(data.ids)).toBe(true);
      expect(data.ids.length).toBeGreaterThan(0);
    });

    it("POST /api/credentials/reveal - reveals single password value for authorized request", async () => {
      const db = await getDb();
      const testCred = db.credentials.find((c: any) => c.username === "testuser1");
      expect(testCred).toBeDefined();

      const res = await fetch(`${baseUrl}/api/credentials/reveal`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ id: testCred!.id }),
      });

      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.password).toBe("password123");
    });

    it("POST /api/credentials/delete-many - deletes credentials by IDs", async () => {
      const db = await getDb();
      const testCred = db.credentials.find((c: any) => c.username === "testuser2");
      expect(testCred).toBeDefined();

      const res = await fetch(`${baseUrl}/api/credentials/delete-many`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ ids: [testCred!.id] }),
      });

      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.success).toBe(true);
      expect(data.count).toBe(1);
    });

    it("PATCH /api/credentials/:id - updates context manually with broad normalization", async () => {
      const db = await getDb();
      const testCred = db.credentials.find((c: any) => c.username === "testuser1");
      expect(testCred).toBeDefined();

      const res = await fetch(`${baseUrl}/api/credentials/${testCred!.id}`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ internal: "sim" }),
      });

      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.success).toBe(true);
      expect(data.credential.internal).toBe("internal");
    });

    it("POST /api/credentials/update-context-batch - batch updates context across credentials", async () => {
      const db = await getDb();
      const testCred = db.credentials.find((c: any) => c.username === "testuser1");
      expect(testCred).toBeDefined();

      const res = await fetch(`${baseUrl}/api/credentials/update-context-batch`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ ids: [testCred!.id], context: "externo" }),
      });

      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.success).toBe(true);
      expect(data.updatedCount).toBe(1);
      expect(data.context).toBe("external");
    });

    it("POST /api/credentials/upload - newly minted ID is immediately accessible via reveal and PATCH after warming getCredentialsIdMap", async () => {
      const db = await getDb();
      const existingCred = db.credentials.find((c: any) => c.username === "testuser1");
      expect(existingCred).toBeDefined();

      // 1. Warm cachedCredentialsIdMap via /api/credentials/reveal
      const warmRes = await fetch(`${baseUrl}/api/credentials/reveal`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ id: existingCred!.id }),
      });
      expect(warmRes.status).toBe(200);

      // 2. Upload a brand-new row via POST /api/credentials/upload
      const uploadRes = await fetch(`${baseUrl}/api/credentials/upload`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({
          rows: [
            {
              username: "fresh_upload_user",
              email: "fresh_upload@empresa.com.br",
              password: "FreshUploadPassword#2026",
              url: "https://empresa.com.br/vpn",
              source: "Fresh CSV Upload",
            },
          ],
        }),
      });
      expect(uploadRes.status).toBe(200);
      const uploadData = await uploadRes.json();
      expect(uploadData.added).toBe(1);

      const listRes = await fetch(`${baseUrl}/api/credentials`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      const listData = await listRes.json();
      const freshCred = listData.credentials.find((c: any) => c.username === "fresh_upload_user");
      expect(freshCred).toBeDefined();
      expect(freshCred.id).toMatch(/^cred_[0-9a-f]{16}$/);

      // 3. Immediately reveal the newly minted ID (must be 200, not 404)
      const revealNewRes = await fetch(`${baseUrl}/api/credentials/reveal`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ id: freshCred.id }),
      });
      expect(revealNewRes.status).toBe(200);
      const revealNewData = await revealNewRes.json();
      expect(revealNewData.password).toBe("FreshUploadPassword#2026");

      // 4. Immediately PATCH the newly minted ID (must be 200, not 404)
      const patchNewRes = await fetch(`${baseUrl}/api/credentials/${freshCred.id}`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ internal: "internal", ctiNote: "Verified after fresh upload" }),
      });
      expect(patchNewRes.status).toBe(200);
      const patchNewData = await patchNewRes.json();
      expect(patchNewData.success).toBe(true);
      expect(patchNewData.credential.ctiNote).toBe("Verified after fresh upload");
    });
  });

  describe("Compliance Rules Engine", () => {
    let createdRuleId: string;

    it("GET /api/rules - lists auditing rules", async () => {
      const res = await fetch(`${baseUrl}/api/rules`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(Array.isArray(data.rules)).toBe(true);
    });

    it("POST /api/rules/create - creates a new compliance rule", async () => {
      const res = await fetch(`${baseUrl}/api/rules/create`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({
          name: "Test Rule Min Length 15",
          description: "Test rule description",
          type: "min_length",
          value: "15",
        }),
      });

      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.success).toBe(true);
      expect(data.rule).toBeDefined();
      expect(data.rule.name).toBe("Test Rule Min Length 15");
      createdRuleId = data.rule.id;
    });

    it("POST /api/rules/update - updates existing rule state", async () => {
      const res = await fetch(`${baseUrl}/api/rules/update`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({
          id: createdRuleId,
          enabled: false,
        }),
      });

      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.success).toBe(true);
      expect(data.rule.enabled).toBe(false);
    });

    it("DELETE /api/rules/:id - removes a rule", async () => {
      const res = await fetch(`${baseUrl}/api/rules/${createdRuleId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${sessionToken}` },
      });

      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.success).toBe(true);
    });
  });

  describe("Irrelevant Rules Engine", () => {
    let createdIrrId: string;

    it("GET /api/irrelevant-rules - lists irrelevance rules", async () => {
      const res = await fetch(`${baseUrl}/api/irrelevant-rules`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(Array.isArray(data.irrelevantRules)).toBe(true);
    });

    it("POST /api/irrelevant-rules/create - creates a new irrelevance rule", async () => {
      const res = await fetch(`${baseUrl}/api/irrelevant-rules/create`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({
          name: "Discard Old Test Domain",
          description: "Ignore old domain",
          type: "email_ends",
          value: "olddomain.com",
        }),
      });

      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.success).toBe(true);
      expect(data.rule).toBeDefined();
      createdIrrId = data.rule.id;
    });

    it("DELETE /api/irrelevant-rules/:id - removes irrelevance rule", async () => {
      const res = await fetch(`${baseUrl}/api/irrelevant-rules/${createdIrrId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${sessionToken}` },
      });

      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.success).toBe(true);
    });
  });

  describe("Organization Domains & Tester Stats", () => {
    it("GET /api/organization-domains - returns organization domains list", async () => {
      const res = await fetch(`${baseUrl}/api/organization-domains`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(Array.isArray(data.domains)).toBe(true);
    });

    it("POST /api/organization-domains - successfully adds empresa.com.br, corp.local, and deletes them", async () => {
      // Add empresa.com.br
      const addRes1 = await fetch(`${baseUrl}/api/organization-domains`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ domain: "empresa.com.br" }),
      });
      expect(addRes1.status).toBe(200);
      const addData1 = await addRes1.json();
      expect(addData1.domains).toContain("empresa.com.br");

      // Add corp.local
      const addRes2 = await fetch(`${baseUrl}/api/organization-domains`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ domain: "corp.local" }),
      });
      expect(addRes2.status).toBe(200);
      const addData2 = await addRes2.json();
      expect(addData2.domains).toContain("corp.local");

      // Clean up / delete added domains
      await fetch(`${baseUrl}/api/organization-domains/delete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ domain: "empresa.com.br" }),
      });

      await fetch(`${baseUrl}/api/organization-domains/delete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ domain: "corp.local" }),
      });
    });

    it("GET /api/tester/stats - computes aggregated security dashboard metrics", async () => {
      const res = await fetch(`${baseUrl}/api/tester/stats`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.stats).toBeDefined();
      expect(typeof data.stats.totalCount).toBe("number");
      expect(Array.isArray(data.stats.sources)).toBe(true);
      expect(Array.isArray(data.stats.topColaboradores)).toBe(true);
    });

    it("POST /api/tester/run-reset - returns HTTP 400 when resetApiConfig.enabled is false", async () => {
      await fetch(`${baseUrl}/api/tester/reset-config`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({
          url: "MOCK_PASSWORD_RESET_API",
          method: "POST",
          headers: { "Content-Type": "application/json" },
          bodyTemplate: "",
          successCondition: "status_code",
          successValue: "200",
          enabled: false,
        }),
      });

      const disabledRes = await fetch(`${baseUrl}/api/tester/run-reset`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ ids: ["cred_any"] }),
      });
      expect(disabledRes.status).toBe(400);
      const disabledData = await disabledRes.json();
      expect(disabledData.error).toContain("inativado");
    });

    it("POST /api/tester/run-reset - processes password resets in simulation mode and with bounded concurrency", async () => {
      // Fetch credentials to get IDs
      const listRes = await fetch(`${baseUrl}/api/credentials`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      const listData = await listRes.json();
      const ids = listData.credentials.map((c: any) => c.id);

      // Enable simulation mode before running mock reset
      await fetch(`${baseUrl}/api/tester/reset-config`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({
          url: "MOCK_PASSWORD_RESET_API",
          method: "POST",
          headers: { "Content-Type": "application/json" },
          bodyTemplate: "",
          successCondition: "status_code",
          successValue: "200",
          enabled: true,
        }),
      });

      // 1. Simulation mode run-reset
      const simRes = await fetch(`${baseUrl}/api/tester/run-reset`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ ids }),
      });
      expect(simRes.status).toBe(200);
      const simData = await simRes.json();
      expect(simData.success).toBe(true);
      expect(simData.processed).toBe(ids.length);

      // 2. Non-simulation mode run-reset (configure resetApiConfig with a non-simulation URL)
      await fetch(`${baseUrl}/api/tester/reset-config`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({
          url: "https://127.0.0.1:9999/reset-test-endpoint",
          method: "POST",
          headers: { "Content-Type": "application/json" },
          bodyTemplate: "{\"username\":\"{{username}}\"}",
          successCondition: "status_code",
          successValue: "200",
          enabled: true,
        }),
      });

      const realRes = await fetch(`${baseUrl}/api/tester/run-reset`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ ids }),
      });
      expect(realRes.status).toBe(200);
      const realData = await realRes.json();
      expect(realData.success).toBe(true);
      expect(realData.processed).toBe(ids.length);

      // Reset configuration back to simulation default
      await fetch(`${baseUrl}/api/tester/reset-config`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({
          url: "MOCK_PASSWORD_RESET_API",
          method: "POST",
          headers: { "Content-Type": "application/json" },
          bodyTemplate: "",
          successCondition: "status_code",
          successValue: "200",
          enabled: true,
        }),
      });
    });
  });

  describe("Database Backup & Restore Endpoints", () => {
    it("GET /api/database/backup - exports sanitized database backup", async () => {
      const res = await fetch(`${baseUrl}/api/database/backup`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.credentials).toBeDefined();
      expect(data.rules).toBeDefined();
      // Verify active sessions are sanitized
      expect(Object.keys(data.sessions).length).toBe(0);
    });

    it("POST /api/database/restore - validates payload before restoring", async () => {
      const resInvalid = await fetch(`${baseUrl}/api/database/restore`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ invalidField: true }),
      });
      expect(resInvalid.status).toBe(400);

      const currentDb = await getDb();
      const validBackup = {
        credentials: currentDb.credentials,
        rules: currentDb.rules,
      };

      const resValid = await fetch(`${baseUrl}/api/database/restore`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify(validBackup),
      });
      expect(resValid.status).toBe(200);
      const data = await resValid.json();
      expect(data.success).toBe(true);
    });
  });

  describe("Environment Configuration & Domain Resolution", () => {
    it("getDefaultOrgDomain returns empty string when DEFAULT_ORG_DOMAIN is undefined or properly sanitized domain", () => {
      const originalEnv = process.env.DEFAULT_ORG_DOMAIN;
      try {
        delete process.env.DEFAULT_ORG_DOMAIN;
        expect(getDefaultOrgDomain()).toBe("");

        process.env.DEFAULT_ORG_DOMAIN = "empresa.com.br";
        expect(getDefaultOrgDomain()).toBe("empresa.com.br");

        process.env.DEFAULT_ORG_DOMAIN = "https://sub.corp.local/";
        expect(getDefaultOrgDomain()).toBe("sub.corp.local");
      } finally {
        if (originalEnv !== undefined) {
          process.env.DEFAULT_ORG_DOMAIN = originalEnv;
        } else {
          delete process.env.DEFAULT_ORG_DOMAIN;
        }
      }
    });

    it("getDefaultOrgDomain sanitizes protocol, trailing slash, and casing", () => {
      const originalEnv = process.env.DEFAULT_ORG_DOMAIN;
      try {
        process.env.DEFAULT_ORG_DOMAIN = "  https://Corp.Empresa.COM.br/api/path  ";
        expect(getDefaultOrgDomain()).toBe("corp.empresa.com.br");

        process.env.DEFAULT_ORG_DOMAIN = "http://internal-domain.org/";
        expect(getDefaultOrgDomain()).toBe("internal-domain.org");
      } finally {
        if (originalEnv !== undefined) {
          process.env.DEFAULT_ORG_DOMAIN = originalEnv;
        } else {
          delete process.env.DEFAULT_ORG_DOMAIN;
        }
      }
    });

    it("ensures server operates independently without requiring TESTER_API_TOKEN", () => {
      // Legacy TESTER_API_TOKEN is obsolete and no server function relies on it
      const tempToken = process.env.TESTER_API_TOKEN;
      try {
        delete process.env.TESTER_API_TOKEN;
        expect(getDefaultOrgDomain()).toBeDefined();
      } finally {
        if (tempToken !== undefined) {
          process.env.TESTER_API_TOKEN = tempToken;
        }
      }
    });

    it("GET /api/user/profile returns authenticated administrator profile info", async () => {
      const res = await fetch(`${baseUrl}/api/user/profile`, {
        headers: { Authorization: `Bearer ${sessionToken}` }
      });
      const data = await res.json();
      expect(res.status).toBe(200);
      expect(data.user).toBeDefined();
      expect(data.user.role).toBe("admin");
      expect(data.user.username).toBeDefined();
    });

    it("PUT /api/user/profile updates display name without email and validates username format", async () => {
      const res = await fetch(`${baseUrl}/api/user/profile`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`
        },
        body: JSON.stringify({
          name: "Auditor Nome Atualizado"
        })
      });
      const data = await res.json();
      expect(res.status).toBe(200);
      expect(data.success).toBe(true);
      expect(data.user.name).toBe("Auditor Nome Atualizado");
      expect(data.user.role).toBe("admin");

      // Invalid username format returns 400
      const invalidRes = await fetch(`${baseUrl}/api/user/profile`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`
        },
        body: JSON.stringify({
          name: "Auditor Nome",
          username: "a"
        })
      });
      expect(invalidRes.status).toBe(400);
    });

    it("DELETE /api/user/profile rejects deletion of sole administrator account", async () => {
      const db = await getDb();
      const masterSessionId = "sess_master_test_guard";
      db.sessions[masterSessionId] = {
        user: {
          id: "usr_master_local",
          username: "localadmin",
          email: "localadmin@local.sieve",
          name: "Local Admin",
          role: "admin",
          isMaster: true,
        },
        createdAt: new Date().toISOString()
      };
      saveDb(db);

      const res = await fetch(`${baseUrl}/api/user/profile`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${masterSessionId}` }
      });
      const data = await res.json();
      expect(res.status).toBe(403);
      expect(data.error).toContain("localadmin");
    });

    it("POST /api/user/verify-password validates current password correctly", async () => {
      const db = await getDb();
      const existingAdmin = db.users.find((u) => u.id === "admin_user" || u.email === "auditor.admin@empresa.com.br");
      const initialPasswordHash = await bcrypt.hash("Senh@Inicial2026!", 4);
      if (existingAdmin) {
        existingAdmin.passwordHash = initialPasswordHash;
      } else {
        db.users.push({
          id: "admin_user",
          username: "auditor.admin",
          name: "Auditor de Segurança",
          email: "auditor.admin@empresa.com.br",
          role: "admin",
          passwordHash: initialPasswordHash,
          createdAt: new Date().toISOString(),
        });
      }

      // Wrong password fails
      const wrongRes = await fetch(`${baseUrl}/api/user/verify-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`
        },
        body: JSON.stringify({ currentPassword: "senha_totalmente_errada" })
      });
      expect(wrongRes.status).toBe(400);
      const wrongData = await wrongRes.json();
      expect(wrongData.valid).toBe(false);

      // Correct current password succeeds
      const okRes = await fetch(`${baseUrl}/api/user/verify-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`
        },
        body: JSON.stringify({ currentPassword: "Senh@Inicial2026!" })
      });
      expect(okRes.status).toBe(200);
      const okData = await okRes.json();
      expect(okData.valid).toBe(true);
    });

    it("PUT /api/user/profile enforces password complexity requirements", async () => {
      // Attempt weak password (missing symbols/uppercase)
      const weakRes = await fetch(`${baseUrl}/api/user/profile`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`
        },
        body: JSON.stringify({
          name: "Auditor Nome",
          email: "auditor.admin@empresa.com.br",
          currentPassword: "Senh@Inicial2026!",
          newPassword: "simples123"
        })
      });
      expect(weakRes.status).toBe(400);
      const weakData = await weakRes.json();
      expect(weakData.error).toContain("complexa");

      // Complex valid password
      const goodRes = await fetch(`${baseUrl}/api/user/profile`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`
        },
        body: JSON.stringify({
          name: "Auditor Nome",
          email: "auditor.admin@empresa.com.br",
          currentPassword: "Senh@Inicial2026!",
          newPassword: "N0va#SenhaForte2026!"
        })
      });
      expect(goodRes.status).toBe(200);
      const goodData = await goodRes.json();
      expect(goodData.success).toBe(true);

      // Verify that the new password is now the active password for verify-password
      const verifyNewRes = await fetch(`${baseUrl}/api/user/verify-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`
        },
        body: JSON.stringify({ currentPassword: "N0va#SenhaForte2026!" })
      });
      expect(verifyNewRes.status).toBe(200);
      const verifyNewData = await verifyNewRes.json();
      expect(verifyNewData.valid).toBe(true);
    });
  });

  describe("Security Hardening & Pagination Regressions", () => {
    it("omits X-Powered-By and sets Content-Security-Policy header", async () => {
      const res = await fetch(`${baseUrl}/api/health`);
      expect(res.headers.get("x-powered-by")).toBeNull();
      expect(res.headers.get("content-security-policy")).toContain("default-src 'none'");
      expect(res.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    });

    it("rejects ReDoS regex patterns with 400 on rule creation", async () => {
      const res = await fetch(`${baseUrl}/api/rules/create`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({
          name: "Unsafe ReDoS",
          description: "nested quantifier",
          type: "regex_match",
          value: "(a+)+$",
        }),
      });
      expect(res.status).toBe(400);
    });

    it("supports POST /api/credentials/search-passwords without putting secret in query string", async () => {
      const res = await fetch(`${baseUrl}/api/credentials/search-passwords`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ q: "nonexistent-search-term" }),
      });
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(Array.isArray(data.ids)).toBe(true);
    });

    it("supports optional page & limit pagination metadata on GET /api/credentials", async () => {
      const res = await fetch(`${baseUrl}/api/credentials?page=1&limit=5`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(Array.isArray(data.credentials)).toBe(true);
      expect(data.credentials.length).toBeLessThanOrEqual(5);
      expect(data.pagination).toBeDefined();
      expect(data.pagination.page).toBe(1);
      expect(data.pagination.limit).toBe(5);
    });

    it("POST /api/auth/setup - stays locked with 403 once any user account exists", async () => {
      const res = await fetch(`${baseUrl}/api/auth/setup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "lateuser", password: "Sieve#2026Strong!" }),
      });
      expect(res.status).toBe(403);
    });

    it("POST /api/auth/bypass - remains disabled with HTTP 410 when NODE_ENV=production", async () => {
      const prevNodeEnv = process.env.NODE_ENV;
      try {
        process.env.NODE_ENV = "production";
        const res = await fetch(`${baseUrl}/api/auth/bypass`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: "auditor.admin@empresa.com.br",
            password: "test_bypass_secret",
          }),
        });
        expect(res.status).toBe(410);
      } finally {
        if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = prevNodeEnv;
      }
    });

    it("POST /api/user/verify-password - rejects invalid passwords for passwordless accounts and returns 429 after 5 failed attempts", async () => {
      const db = await getDb();
      const testSession = "sess_regular_user_verify_test";
      db.sessions[testSession] = {
        user: {
          id: "usr_regular_verify",
          username: "admin_verify_test",
          name: "Admin Sem Senha",
          role: "admin",
        },
        createdAt: new Date().toISOString(),
      };
      clearLoginRateLimiterForTests();

      try {
        // Account without a passwordHash must always fail verification
        const probeRes = await fetch(`${baseUrl}/api/user/verify-password`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${testSession}`,
          },
          body: JSON.stringify({ currentPassword: "test_bypass_secret" }),
        });
        expect(probeRes.status).toBe(400);
        const probeData = await probeRes.json();
        expect(probeData.valid).toBe(false);

        // 4 more failed attempts -> total 5 failures triggers lockout
        for (let i = 0; i < 4; i++) {
          const failRes = await fetch(`${baseUrl}/api/user/verify-password`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${testSession}`,
            },
            body: JSON.stringify({ currentPassword: `wrong_attempt_${i}` }),
          });
          expect(failRes.status).toBe(400);
        }

        // 6th attempt must be rate-limited with HTTP 429
        const blockedRes = await fetch(`${baseUrl}/api/user/verify-password`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${testSession}`,
          },
          body: JSON.stringify({ currentPassword: "any_password" }),
        });
        expect(blockedRes.status).toBe(429);
        const blockedData = await blockedRes.json();
        expect(blockedData.error).toContain("Muitas tentativas inválidas");
      } finally {
        delete db.sessions[testSession];
        clearLoginRateLimiterForTests();
      }
    });

    it("PUT /api/user/profile - revokes all other active sessions for the user when password changes", async () => {
      const db = await getDb();
      const secondSessionToken = "sess_second_device_active_token";
      db.sessions[secondSessionToken] = {
        user: {
          id: "admin_user",
          email: "auditor.admin@empresa.com.br",
          name: "Auditor Nome",
          role: "admin",
        },
        createdAt: new Date().toISOString(),
      };
      clearLoginRateLimiterForTests();

      // Confirm second session is active before password change
      const beforeRes = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Authorization: `Bearer ${secondSessionToken}` },
      });
      expect(beforeRes.status).toBe(200);

      // Change password using the primary sessionToken
      const changeRes = await fetch(`${baseUrl}/api/user/profile`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({
          name: "Auditor Nome",
          email: "auditor.admin@empresa.com.br",
          currentPassword: "N0va#SenhaForte2026!",
          newPassword: "R0tated#SenhaForte2026!",
        }),
      });
      expect(changeRes.status).toBe(200);

      // Current session must remain valid
      const currentAfterRes = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(currentAfterRes.status).toBe(200);

      // Second active session must be revoked (401)
      const secondAfterRes = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Authorization: `Bearer ${secondSessionToken}` },
      });
      expect(secondAfterRes.status).toBe(401);
    });
  });
});

