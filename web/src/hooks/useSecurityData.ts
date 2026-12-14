import { useCallback, useEffect, useRef, useState } from 'react';
import { securityApi } from '../api/client';
import type {
  DeviceInfo,
  ProcessInfo,
  SecureBootStatus,
  SecurityAlert,
  SecurityEvent,
  SystemOverview,
} from '../types/security';

export interface SecurityState {
  overview: SystemOverview | null;
  secureBoot: SecureBootStatus | null;
  processes: ProcessInfo[];
  devices: DeviceInfo[];
  events: SecurityEvent[];
  alerts: SecurityAlert[];
  loading: boolean;
  error: string | null;
  streamConnected: boolean;
  refresh: () => Promise<void>;
  triggerScan: () => Promise<void>;
  acknowledgeAlert: (id: number) => Promise<void>;
}

export function useSecurityData(): SecurityState {
  const [overview, setOverview] = useState<SystemOverview | null>(null);
  const [secureBoot, setSecureBoot] = useState<SecureBootStatus | null>(null);
  const [processes, setProcesses] = useState<ProcessInfo[]>([]);
  const [devices, setDevices] = useState<DeviceInfo[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [streamConnected, setStreamConnected] = useState(false);

  const throttleRef = useRef<number | null>(null);
  const inFlightRef = useRef(false);

  const refresh = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    try {
      const [ov, sb, procs, devs, evts, alts] = await Promise.all([
        securityApi.getOverview(),
        securityApi.getSecureBoot(),
        securityApi.getProcesses(),
        securityApi.getDevices(),
        securityApi.getEvents(250),
        securityApi.getAlerts(200),
      ]);
      setOverview(ov);
      setSecureBoot(sb);
      setProcesses(procs);
      setDevices(devs);
      setEvents(evts);
      setAlerts(alts);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ошибка связи с демоном');
    } finally {
      inFlightRef.current = false;
      setLoading(false);
    }
  }, []);

  const scheduleRefresh = useCallback(() => {
    if (throttleRef.current !== null) return;
    throttleRef.current = window.setTimeout(() => {
      throttleRef.current = null;
      void refresh();
    }, 800);
  }, [refresh]);

  useEffect(() => {
    void refresh();
    const unsubscribe = securityApi.subscribeStream(
      () => {
        setStreamConnected(true);
        scheduleRefresh();
      },
      () => {
        setStreamConnected(false);
      }
    );
    const pollId = window.setInterval(() => {
      void refresh();
    }, 10000);

    return () => {
      unsubscribe();
      window.clearInterval(pollId);
      if (throttleRef.current !== null) {
        window.clearTimeout(throttleRef.current);
      }
    };
  }, [refresh, scheduleRefresh]);

  const triggerScan = useCallback(async () => {
    await securityApi.triggerScan();
    await refresh();
  }, [refresh]);

  const acknowledgeAlert = useCallback(
    async (id: number) => {
      await securityApi.acknowledgeAlert(id);
      await refresh();
    },
    [refresh]
  );

  return {
    overview,
    secureBoot,
    processes,
    devices,
    events,
    alerts,
    loading,
    error,
    streamConnected,
    refresh,
    triggerScan,
    acknowledgeAlert,
  };
}
