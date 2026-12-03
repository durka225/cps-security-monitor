import { useMemo, useState } from 'react';
import type { SecurityEvent } from '../types/security';
import {
  eventTypeLabel,
  formatTimestampNs,
  severityLabel,
} from '../utils/formatters';

interface EventsPanelProps {
  events: SecurityEvent[];
}

const SUBSYSTEMS = ['', 'proc', 'usb', 'net', 'pci', 'platform', 'kernel'];

export function EventsPanel({ events }: EventsPanelProps) {
  const [subsystem, setSubsystem] = useState('');

  const filtered = useMemo(
    () => (subsystem ? events.filter((e) => e.subsystem === subsystem) : events),
    [events, subsystem]
  );

  return (
    <div>
      <div className="page-header">
        <h1>Журнал событий ядра</h1>
        <span className="page-note">
          Поток записей из символьного устройства /dev/cps_secmon
        </span>
      </div>

      <section className="section-block">
        <div className="section-head">
          <h2>События ({filtered.length}, последние 250)</h2>
          <div className="toolbar">
            <select
              className="select"
              value={subsystem}
              onChange={(e) => setSubsystem(e.target.value)}
            >
              {SUBSYSTEMS.map((s) => (
                <option key={s || 'all'} value={s}>
                  {s ? `Подсистема: ${s}` : 'Все подсистемы'}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Время</th>
                <th>Уровень</th>
                <th>Подсистема</th>
                <th>Тип</th>
                <th>Процесс / UID</th>
                <th>Детали</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="empty-cell">
                    Нет событий для выбранного фильтра
                  </td>
                </tr>
              ) : (
                filtered.map((e) => (
                  <tr key={e.seq_id}>
                    <td className="mono">{e.seq_id}</td>
                    <td className="mono">{formatTimestampNs(e.timestamp_ns)}</td>
                    <td>
                      <span className={`tag ${e.severity}`}>
                        {severityLabel(e.severity)}
                      </span>
                    </td>
                    <td className="mono">{e.subsystem}</td>
                    <td>{eventTypeLabel(e.type_name)}</td>
                    <td className="mono">
                      {e.pid > 0 ? `${e.comm} (${e.pid}, uid=${e.uid})` : '—'}
                    </td>
                    <td className="mono truncate" title={e.detail}>
                      {e.detail}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
