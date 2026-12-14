import type {
  SecureBootStatus,
  SecurityAlert,
  SecurityEvent,
  SystemOverview,
} from '../types/security';
import {
  eventTypeLabel,
  formatTimestampNs,
  severityLabel,
} from '../utils/formatters';

interface OverviewPanelProps {
  overview: SystemOverview | null;
  secureBoot: SecureBootStatus | null;
  events: SecurityEvent[];
  alerts: SecurityAlert[];
  onAckAlert: (id: number) => void;
}

export function OverviewPanel({
  overview,
  secureBoot,
  events,
  alerts,
  onAckAlert,
}: OverviewPanelProps) {
  const activeAlerts = alerts.filter((a) => !a.acknowledged).slice(0, 8);
  const recentEvents = events.slice(0, 12);

  return (
    <div>
      <div className="page-header">
        <h1>Сводка состояния безопасности</h1>
        <span className="page-note">
          Данные из модуля ядра /dev/cps_secmon и системных интерфейсов Linux
        </span>
      </div>

      <div className="metrics-strip">
        <div className="metric-cell">
          <div className="metric-label">Модуль ядра</div>
          <div className={`metric-value ${overview?.kernel_device_connected ? 'ok' : 'danger'}`}>
            {overview?.kernel_device_connected ? 'АКТИВЕН' : 'ОТКЛЮЧЁН'}
          </div>
          <div className="metric-sub">/dev/cps_secmon</div>
        </div>

        <div className="metric-cell">
          <div className="metric-label">Secure Boot</div>
          <div className={`metric-value ${overview?.secure_boot_enabled ? 'ok' : 'warn'}`}>
            {overview?.secure_boot_enabled ? 'ВКЛ' : 'НЕ ПОДТВ.'}
          </div>
          <div className="metric-sub">
            lockdown: {secureBoot?.lockdown_mode || '—'}
          </div>
        </div>

        <div className="metric-cell">
          <div className="metric-label">Активные инциденты</div>
          <div className={`metric-value ${(overview?.high_critical_alerts ?? 0) > 0 ? 'danger' : ''}`}>
            {overview?.active_alerts ?? 0}
          </div>
          <div className="metric-sub">
            high/crit: {overview?.high_critical_alerts ?? 0}
          </div>
        </div>

        <div className="metric-cell">
          <div className="metric-label">Процессы / Устройства</div>
          <div className="metric-value">
            {overview?.process_count ?? 0} / {overview?.device_count ?? 0}
          </div>
          <div className="metric-sub">
            LA: {overview ? overview.host.load_1m.toFixed(2) : '—'}
          </div>
        </div>

        <div className="metric-cell">
          <div className="metric-label">Событий из ядра</div>
          <div className="metric-value">{overview?.total_events ?? 0}</div>
          <div className="metric-sub">
            посл.: {overview ? formatTimestampNs(overview.last_event_ns) : '—'}
          </div>
        </div>
      </div>

      <div className="split-grid">
        <section className="section-block">
          <div className="section-head">
            <h2>Последние события ядра</h2>
            <span className="page-note">последние {recentEvents.length} записей</span>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Время</th>
                  <th>Подсистема</th>
                  <th>Событие</th>
                  <th>Детали</th>
                </tr>
              </thead>
              <tbody>
                {recentEvents.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="empty-cell">
                      Событий пока нет
                    </td>
                  </tr>
                ) : (
                  recentEvents.map((e) => (
                    <tr key={e.seq_id}>
                      <td className="mono">{formatTimestampNs(e.timestamp_ns)}</td>
                      <td className="mono">{e.subsystem}</td>
                      <td>{eventTypeLabel(e.type_name)}</td>
                      <td className="mono truncate" title={e.detail}>
                        {e.comm ? `${e.comm} (${e.pid}) ` : ''}
                        {e.detail}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>

        <section className="section-block">
          <div className="section-head">
            <h2>Неподтверждённые инциденты</h2>
            <span className="page-note">
              показано {activeAlerts.length} из {overview?.active_alerts ?? activeAlerts.length}
            </span>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Уровень</th>
                  <th>Правило / Описание</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {activeAlerts.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="empty-cell">
                      Активных инцидентов нет
                    </td>
                  </tr>
                ) : (
                  activeAlerts.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <span className={`tag ${a.severity}`}>
                          {severityLabel(a.severity)}
                        </span>
                      </td>
                      <td>
                        <div>
                          <span className="mono">{a.rule_id}</span> — {a.title}
                        </div>
                        <div className="page-note mono">{a.description}</div>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn"
                          onClick={() => onAckAlert(a.id)}
                        >
                          Принять
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
