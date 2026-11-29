import { useMemo, useState } from 'react';
import type { ProcessInfo } from '../types/security';
import { formatMemoryKb } from '../utils/formatters';

interface ProcessesPanelProps {
  processes: ProcessInfo[];
}

export function ProcessesPanel({ processes }: ProcessesPanelProps) {
  const [query, setQuery] = useState('');
  const [onlyRoot, setOnlyRoot] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return processes.filter((p) => {
      if (onlyRoot && p.uid !== 0) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        String(p.pid).includes(q) ||
        p.cmdline.toLowerCase().includes(q) ||
        p.exe_path.toLowerCase().includes(q)
      );
    });
  }, [processes, query, onlyRoot]);

  return (
    <div>
      <div className="page-header">
        <h1>Загруженные процессы</h1>
        <span className="page-note">
          Показано {filtered.length} из {processes.length}
        </span>
      </div>

      <section className="section-block">
        <div className="section-head">
          <h2>Таблица процессов (/proc)</h2>
          <div className="toolbar">
            <input
              className="input"
              type="search"
              placeholder="Поиск по PID, имени, пути..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <label className="mono">
              <input
                type="checkbox"
                checked={onlyRoot}
                onChange={(e) => setOnlyRoot(e.target.checked)}
              />{' '}
              только UID=0
            </label>
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>PID</th>
                <th>PPID</th>
                <th>UID</th>
                <th>Сост.</th>
                <th>Имя</th>
                <th>RSS</th>
                <th>Командная строка / путь</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((p) => (
                <tr key={p.pid}>
                  <td className="mono">{p.pid}</td>
                  <td className="mono">{p.ppid}</td>
                  <td className="mono">{p.uid}</td>
                  <td className="mono">{p.state}</td>
                  <td className="mono">{p.name}</td>
                  <td className="mono">{formatMemoryKb(p.rss_kb)}</td>
                  <td
                    className="mono truncate"
                    title={p.cmdline || p.exe_path}
                  >
                    {p.cmdline || p.exe_path || '[kernel thread]'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
