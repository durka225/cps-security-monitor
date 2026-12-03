import type { SecurityAlert } from '../types/security';
import { formatTimestampNs, severityLabel } from '../utils/formatters';

interface AlertsPanelProps {
  alerts: SecurityAlert[];
  onAckAlert: (id: number) => void;
}

export function AlertsPanel({ alerts, onAckAlert }: AlertsPanelProps) {
  return (
    <div>
      <div className="page-header">
        <h1>Инциденты информационной безопасности</h1>
        <span className="page-note">
          Срабатывания правил анализа событий ядра и конфигурации загрузки
        </span>
      </div>

      <section className="section-block">
        <div className="section-head">
          <h2>Список инцидентов ({alerts.length})</h2>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Время</th>
                <th>Уровень</th>
                <th>Правило</th>
                <th>Описание</th>
                <th>Статус</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {alerts.length === 0 ? (
                <tr>
                  <td colSpan={7} className="empty-cell">
                    Инциденты не зарегистрированы
                  </td>
                </tr>
              ) : (
                alerts.map((a) => (
                  <tr key={a.id}>
                    <td className="mono">{a.id}</td>
                    <td className="mono">{formatTimestampNs(a.timestamp_ns)}</td>
                    <td>
                      <span className={`tag ${a.severity}`}>
                        {severityLabel(a.severity)}
                      </span>
                    </td>
                    <td className="mono">{a.rule_id}</td>
                    <td>
                      <div>{a.title}</div>
                      <div className="page-note mono">{a.description}</div>
                    </td>
                    <td>
                      <span className={`tag ${a.acknowledged ? 'ok' : 'warn'}`}>
                        {a.acknowledged ? 'ПРИНЯТ' : 'АКТИВЕН'}
                      </span>
                    </td>
                    <td>
                      {!a.acknowledged && (
                        <button
                          type="button"
                          className="btn"
                          onClick={() => onAckAlert(a.id)}
                        >
                          Подтвердить
                        </button>
                      )}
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
