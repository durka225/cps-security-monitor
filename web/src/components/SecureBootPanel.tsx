import type { SecureBootStatus } from '../types/security';
import { formatTimestampNs } from '../utils/formatters';

interface SecureBootPanelProps {
  secureBoot: SecureBootStatus | null;
}

export function SecureBootPanel({ secureBoot }: SecureBootPanelProps) {
  return (
    <div>
      <div className="page-header">
        <h1>Secure Boot и целостность ядра</h1>
        <span className="page-note">
          Проверка: {secureBoot ? formatTimestampNs(secureBoot.checked_at_ns) : '—'}
        </span>
      </div>

      <section className="section-block">
        <div className="section-head">
          <h2>Параметры платформы</h2>
        </div>
        <div className="kv-list">
          <div className="kv-row">
            <div className="kv-key">Модель платформы</div>
            <div className="kv-val">{secureBoot?.platform_model || '—'}</div>
          </div>
          <div className="kv-row">
            <div className="kv-key">Режим загрузки</div>
            <div className="kv-val">{secureBoot?.boot_mode || '—'}</div>
          </div>
          <div className="kv-row">
            <div className="kv-key">Kernel Lockdown</div>
            <div className="kv-val">{secureBoot?.lockdown_mode || '—'}</div>
          </div>
          <div className="kv-row">
            <div className="kv-key">kernel.tainted</div>
            <div className="kv-val">
              {secureBoot ? `0x${secureBoot.kernel_taint_mask.toString(16)}` : '—'}
            </div>
          </div>
        </div>
      </section>

      <section className="section-block">
        <div className="section-head">
          <h2>Результаты проверок</h2>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Проверка</th>
                <th>Значение</th>
                <th>Статус</th>
                <th>Примечание</th>
              </tr>
            </thead>
            <tbody>
              {(secureBoot?.checks ?? []).map((c) => (
                <tr key={c.key}>
                  <td>{c.label}</td>
                  <td className="mono">{c.value}</td>
                  <td>
                    <span className={`tag ${c.status}`}>
                      {c.status.toUpperCase()}
                    </span>
                  </td>
                  <td>{c.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
