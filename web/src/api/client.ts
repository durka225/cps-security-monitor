import type {
  DeviceInfo,
  ProcessInfo,
  SecureBootStatus,
  SecurityAlert,
  SecurityEvent,
  SystemOverview,
} from '../types/security';
import { demoSecurityApi, triggerDemoIncident, type SimIncidentKind } from './demoClient';

export const IS_DEMO_MODE = import.meta.env.VITE_DEMO_MODE === 'true';

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} (${url})`);
  }
  return res.json() as Promise<T>;
}

const httpSecurityApi = {
  getOverview: () => fetchJson<SystemOverview>('/api/v1/overview'),
  getSecureBoot: () => fetchJson<SecureBootStatus>('/api/v1/secure-boot'),
  getProcesses: () => fetchJson<ProcessInfo[]>('/api/v1/processes'),
  getDevices: () => fetchJson<DeviceInfo[]>('/api/v1/devices'),
  getEvents: (limit = 200, subsystem = '') => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (subsystem) params.set('subsystem', subsystem);
    return fetchJson<SecurityEvent[]>(`/api/v1/events?${params.toString()}`);
  },
  getAlerts: (limit = 200) =>
    fetchJson<SecurityAlert[]>(`/api/v1/alerts?limit=${limit}`),
  acknowledgeAlert: (id: number) =>
    fetchJson<{ acknowledged: boolean }>(`/api/v1/alerts/${id}/ack`, {
      method: 'POST',
    }),
  triggerScan: () =>
    fetchJson<{ status: string }>('/api/v1/scan', { method: 'POST' }),
  subscribeStream: (onUpdate: () => void, onError: () => void): (() => void) => {
    const es = new EventSource('/api/v1/events/stream');
    es.addEventListener('update', onUpdate);
    es.onerror = onError;
    return () => es.close();
  },
};

export const securityApi = IS_DEMO_MODE ? demoSecurityApi : httpSecurityApi;

export function simulateDemoEvent(kind: SimIncidentKind) {
  if (IS_DEMO_MODE) {
    triggerDemoIncident(kind);
  }
}
