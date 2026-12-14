import { describe, it, expect } from "vitest";
import { getCredentialsMap, getCredentialsIdMap } from "../../server";

describe("getCredentialsMap & getCredentialsIdMap Caching Performance", () => {
  describe("getCredentialsMap (Composite Key Map)", () => {
    it("builds correct composite key map for credentials in db", () => {
      const mockDb = {
        credentials: [
          { id: "cred_1", username: "user1", email: "user1@test.com", url: "https://test.com", password: "pass1" },
          { id: "cred_2", username: "user2", email: "user2@test.com", url: "https://test.com", password: "pass2" },
        ],
      };

      const keyMap = getCredentialsMap(mockDb);
      // Indexes both exact composite key and identity key per credential
      expect(keyMap.size).toBe(4);
      expect(keyMap.get("user1@test.com|user1|https://test.com|pass1")).toBe(0);
      expect(keyMap.get("user1@test.com|user1|https://test.com")).toBe(0);
      expect(keyMap.get("user2@test.com|user2|https://test.com|pass2")).toBe(1);
      expect(keyMap.get("user2@test.com|user2|https://test.com")).toBe(1);
    });

    it("caches and reuses map instance when credentials array reference is unchanged", () => {
      const mockDb = {
        credentials: [
          { id: "cred_a", username: "usera", email: "usera@test.com" },
        ],
      };

      const map1 = getCredentialsMap(mockDb);
      const map2 = getCredentialsMap(mockDb);

      expect(map1).toBe(map2); // Exact same reference
    });

    it("invalidates cache when db.credentials array reference changes", () => {
      const mockDb = {
        credentials: [
          { id: "cred_a", username: "usera", email: "usera@test.com" },
        ],
      };

      const map1 = getCredentialsMap(mockDb);

      mockDb.credentials = [
        ...mockDb.credentials,
        { id: "cred_b", username: "userb", email: "userb@test.com" },
      ];

      const map2 = getCredentialsMap(mockDb);

      expect(map1).not.toBe(map2);
      expect(map2.size).toBe(4);
      expect(map2.get("userb@test.com|userb|")).toBe(1);
    });

    it("demonstrates measurable performance improvement for composite key map on 20,000 items across 100 requests", () => {
      const credentials: any[] = [];
      for (let i = 0; i < 20000; i++) {
        credentials.push({
          id: `cred_${i}`,
          username: `user_${i}`,
          email: `user_${i}@corp.com`,
          url: `https://site_${i}.com`,
          password: `password_${i}`,
        });
      }

      const largeDb = { credentials };

      // Baseline measurement: Repeated Map creation per bulk request (100 requests)
      const iterations = 100;
      const startUncached = performance.now();
      for (let iter = 0; iter < iterations; iter++) {
        const map = new Map<string, number>();
        for (let idx = 0; idx < largeDb.credentials.length; idx++) {
          const c = largeDb.credentials[idx];
          const key = `${String(c.email || "").toLowerCase()}|${String(c.username || "").toLowerCase()}|${String(c.url || "").toLowerCase()}|${String(c.password || "")}`;
          map.set(key, idx);
        }
        map.get("user_10000@corp.com|user_10000|https://site_10000.com|password_10000");
      }
      const uncachedDuration = performance.now() - startUncached;

      // Optimized measurement: Continuous cached getCredentialsMap across 100 requests
      const startCached = performance.now();
      for (let iter = 0; iter < iterations; iter++) {
        const map = getCredentialsMap(largeDb);
        map.get("user_10000@corp.com|user_10000|https://site_10000.com|password_10000");
      }
      const cachedDuration = performance.now() - startCached;

      console.log(`[Benchmark - Composite Key Map] 20,000 items x 100 iterations:`);
      console.log(`  - Uncached Map creation duration: ${uncachedDuration.toFixed(2)} ms`);
      console.log(`  - Cached Map access duration:     ${cachedDuration.toFixed(2)} ms`);
      console.log(`  - Speedup factor:                 ${(uncachedDuration / Math.max(cachedDuration, 0.001)).toFixed(2)}x faster`);

      expect(cachedDuration).toBeLessThan(uncachedDuration);
    }, 15000);
  });

  describe("getCredentialsIdMap (ID Map)", () => {
    it("builds correct ID map for credentials in db", () => {
      const mockDb = {
        credentials: [
          { id: "cred_1", username: "user1", email: "user1@test.com" },
          { id: "cred_2", username: "user2", email: "user2@test.com" },
        ],
      };

      const idMap = getCredentialsIdMap(mockDb);
      expect(idMap.size).toBe(2);
      expect(idMap.get("cred_1")).toBe(0);
      expect(idMap.get("cred_2")).toBe(1);
    });

    it("caches and reuses map instance when credentials array reference is unchanged", () => {
      const mockDb = {
        credentials: [
          { id: "cred_a", username: "usera" },
          { id: "cred_b", username: "userb" },
        ],
      };

      const map1 = getCredentialsIdMap(mockDb);
      const map2 = getCredentialsIdMap(mockDb);

      expect(map1).toBe(map2);
    });

    it("invalidates cache when db.credentials array reference changes", () => {
      const mockDb = {
        credentials: [
          { id: "cred_a", username: "usera" },
        ],
      };

      const map1 = getCredentialsIdMap(mockDb);

      mockDb.credentials = [
        ...mockDb.credentials,
        { id: "cred_b", username: "userb" },
      ];

      const map2 = getCredentialsIdMap(mockDb);

      expect(map1).not.toBe(map2);
      expect(map2.size).toBe(2);
      expect(map2.get("cred_b")).toBe(1);
    });

    it("demonstrates measurable performance improvement for ID map on 20,000 items across 100 requests", () => {
      const credentials: any[] = [];
      for (let i = 0; i < 20000; i++) {
        credentials.push({
          id: `cred_${i}`,
          username: `user_${i}`,
          email: `user_${i}@corp.com`,
          password: `password_${i}`,
        });
      }

      const largeDb = { credentials };

      const iterations = 100;
      const startUncached = performance.now();
      for (let iter = 0; iter < iterations; iter++) {
        const map = new Map<string, number>();
        for (let idx = 0; idx < largeDb.credentials.length; idx++) {
          const c = largeDb.credentials[idx];
          if (c && c.id) {
            map.set(c.id, idx);
          }
        }
        map.get("cred_10000");
      }
      const uncachedDuration = performance.now() - startUncached;

      const startCached = performance.now();
      for (let iter = 0; iter < iterations; iter++) {
        const map = getCredentialsIdMap(largeDb);
        map.get("cred_10000");
      }
      const cachedDuration = performance.now() - startCached;

      console.log(`[Benchmark - ID Map] 20,000 items x 100 iterations:`);
      console.log(`  - Uncached Map creation duration: ${uncachedDuration.toFixed(2)} ms`);
      console.log(`  - Cached Map access duration:     ${cachedDuration.toFixed(2)} ms`);
      console.log(`  - Speedup factor:                 ${(uncachedDuration / Math.max(cachedDuration, 0.001)).toFixed(2)}x faster`);

      expect(cachedDuration).toBeLessThan(uncachedDuration);
    });
  });
});
