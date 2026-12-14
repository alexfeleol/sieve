import type { ComplianceRule, Credential, DashboardStats } from '../types';
import { calculateDashboardStats } from './statsEngine';
import type { StatsWorkerRequest, StatsWorkerResponse } from '../workers/statsWorker';

let workerInstance: Worker | null = null;
let workerFailed = false;
let nextRequestId = 1;

const pendingResolvers = new Map<
  number,
  {
    resolve: (stats: DashboardStats) => void;
    fallback: () => DashboardStats;
  }
>();

function getOrCreateWorker(): Worker | null {
  if (workerFailed || typeof Worker === 'undefined') {
    return null;
  }
  if (workerInstance) {
    return workerInstance;
  }
  try {
    const worker = new Worker(new URL('../workers/statsWorker.ts', import.meta.url), {
      type: 'module',
    });

    worker.onmessage = (event: MessageEvent<StatsWorkerResponse>) => {
      const { requestId, stats, error } = event.data || {};
      const entry = pendingResolvers.get(requestId);
      if (!entry) return;
      pendingResolvers.delete(requestId);
      if (stats && !error) {
        entry.resolve(stats);
      } else {
        entry.resolve(entry.fallback());
      }
    };

    worker.onerror = () => {
      workerFailed = true;
      workerInstance = null;
      for (const [id, entry] of pendingResolvers.entries()) {
        pendingResolvers.delete(id);
        entry.resolve(entry.fallback());
      }
    };

    workerInstance = worker;
    return workerInstance;
  } catch {
    workerFailed = true;
    return null;
  }
}

/**
 * Computes DashboardStats asynchronously in a dedicated Web Worker when supported
 * by the browser, keeping the UI thread responsive on large datasets in Static Mode.
 * Falls back transparently to synchronous execution in jsdom/SSR or if Worker fails.
 */
export function calculateDashboardStatsAsync(
  credentials: Credential[],
  rules: ComplianceRule[],
  domains: string[]
): Promise<DashboardStats> {
  const computeSync = () => calculateDashboardStats(credentials, rules, domains);

  // Small datasets complete in < 5ms synchronously; avoid Structured Clone overhead
  if (credentials.length < 500) {
    return Promise.resolve(computeSync());
  }

  const worker = getOrCreateWorker();
  if (!worker) {
    return Promise.resolve(computeSync());
  }

  return new Promise<DashboardStats>((resolve) => {
    const requestId = nextRequestId++;
    pendingResolvers.set(requestId, { resolve, fallback: computeSync });
    try {
      const payload: StatsWorkerRequest = { requestId, credentials, rules, domains };
      worker.postMessage(payload);
    } catch {
      pendingResolvers.delete(requestId);
      resolve(computeSync());
    }
  });
}

/**
 * Terminates the singleton stats worker (used in tests or full session teardown).
 */
export function terminateStatsWorker(): void {
  if (workerInstance) {
    workerInstance.terminate();
    workerInstance = null;
  }
  pendingResolvers.clear();
  workerFailed = false;
}
