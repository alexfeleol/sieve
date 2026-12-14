import { describe, it, expect } from "vitest";
import { getDb, writeDbToDiskAtomic, saveDb } from "../../server";
import fs from "fs";
import path from "path";

describe("Database retrieval & persistence performance benchmark", () => {
  it("benchmarks uncached getDb and atomic write operations", { timeout: 60000 }, async () => {
    const DB_DIR = path.join(process.cwd(), "data");

    // Pre-create DB directory if needed
    await fs.promises.mkdir(DB_DIR, { recursive: true });

    const initialDb = await getDb();
    const initialDbBackup = JSON.parse(JSON.stringify(initialDb));

    try {
      const testDb = {
        credentials: Array.from({ length: 500 }, (_, i) => ({
          id: `cred_${i}`,
          username: `user_${i}`,
          email: `user_${i}@acme.corp`,
          password: `password_${i}`,
          url: "https://portal.acme.corp",
          source: "Leak Test",
          uploadedAt: new Date().toISOString(),
          complianceStatus: "compliant",
          failedRules: [],
          testStatus: "untested",
          passwordHash: "$2b$10$EIXzaYVK1fsbw1ZfbX3OXePaWxn96p36e8J92jA6pA4y5Wq.oE3gC"
        })),
        rules: [],
        irrelevantRules: [],
        apiConfig: {},
        webhookConfig: {},
        resetApiConfig: {},
        n8nConfig: {},
        csvHeaderMapping: {},
        organizationDomains: ["acme.corp"],
        sessions: {},
        sampleLegitBase: []
      };

      // Benchmark 1: Measure writeDbToDiskAtomic performance over multiple iterations
      const writeIterations = 10;
      const writeStart = performance.now();
      for (let i = 0; i < writeIterations; i++) {
        await writeDbToDiskAtomic(testDb);
      }
      const writeEnd = performance.now();
      const writeAvgMs = (writeEnd - writeStart) / writeIterations;

      // Benchmark 2: Measure getDb performance
      const getDbIterations = 10;
      const getDbStart = performance.now();
      for (let i = 0; i < getDbIterations; i++) {
        const db = await getDb();
        expect(db).toBeDefined();
      }
      const getDbEnd = performance.now();
      const getDbAvgMs = (getDbEnd - getDbStart) / getDbIterations;

      console.log(`\n--- BENCHMARK RESULTS ---`);
      console.log(`writeDbToDiskAtomic Average: ${writeAvgMs.toFixed(3)} ms / op (${writeIterations} ops)`);
      console.log(`getDb Average: ${getDbAvgMs.toFixed(3)} ms / op (${getDbIterations} ops)\n`);
    } finally {
      await writeDbToDiskAtomic(initialDbBackup);
    }
  });
});
