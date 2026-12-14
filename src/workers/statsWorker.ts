import type { ComplianceRule, Credential, DashboardStats } from '../types';
import { calculateDashboardStats } from '../lib/statsEngine';

export interface StatsWorkerRequest {
  requestId: number;
  credentials: Credential[];
  rules: ComplianceRule[];
  domains: string[];
}

export interface StatsWorkerResponse {
  requestId: number;
  stats?: DashboardStats;
  error?: string;
}

self.onmessage = (event: MessageEvent<StatsWorkerRequest>) => {
  const { requestId, credentials, rules, domains } = event.data;
  try {
    const stats = calculateDashboardStats(credentials, rules, domains);
    const response: StatsWorkerResponse = { requestId, stats };
    self.postMessage(response);
  } catch (err) {
    const response: StatsWorkerResponse = {
      requestId,
      error: err instanceof Error ? err.message : String(err),
    };
    self.postMessage(response);
  }
};
