import { IS_DEMO_MODE, simulateDemoEvent } from '../api/client';
import type { SystemOverview } from '../types/security';
import { formatUptime } from '../utils/formatters';

interface TopBarProps {
  overview: SystemOverview | null;
  streamConnected: boolean;
  onScan: () => void;
}

export function TopBar({ overview, streamConnected, onScan }: TopBarProps) {
  const host = overview?.host;
  const kernelOk = overview?.kernel_device_connected ?? false;

  return (
    <header className="topbar">
      <div className="topbar-meta">
        <span>узел: {host?.hostname || '—'}</span>
        <span>ядро: {host?.kernel_release || '—'}</span>
        <span>архитектура: {host?.architecture || '—'}</span>
        <span>аптайм: {host ? formatUptime(host.uptime_sec) : '—'}</span>
      </div>

      <div className="topbar-actions">
        {IS_DEMO_MODE && (
          <>
            <span className="tag warn">ДЕМО-СИМУЛЯЦИЯ</span>
            <button
              type="button"
              className="btn"
              onClick={() => simulateDemoEvent('usb')}
            >
              + USB
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => simulateDemoEvent('tmp_exec')}
            >
              + /tmp exec
            </button>
          </>
        )}
        <span className="mono">
          <span className={`status-dot ${kernelOk ? 'ok' : 'fail'}`} />
          {kernelOk ? 'сенсор ядра активен' : 'нет связи с модулем'}
        </span>
        <span className="mono">
          <span className={`status-dot ${streamConnected ? 'ok' : ''}`} />
          {streamConnected ? 'SSE' : 'опрос'}
        </span>
        <button type="button" className="btn btn-primary" onClick={onScan}>
          Обновить срез
        </button>
      </div>
    </header>
  );
}
