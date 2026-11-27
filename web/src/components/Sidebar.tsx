import type { SectionId, SystemOverview } from '../types/security';

interface SidebarProps {
  active: SectionId;
  onSelect: (id: SectionId) => void;
  overview: SystemOverview | null;
}

interface NavEntry {
  id: SectionId;
  label: string;
  count?: number;
  danger?: boolean;
}

export function Sidebar({ active, onSelect, overview }: SidebarProps) {
  const items: NavEntry[] = [
    { id: 'overview', label: 'Сводка' },
    { id: 'secure-boot', label: 'Secure Boot и ядро' },
    { id: 'processes', label: 'Процессы', count: overview?.process_count },
    { id: 'devices', label: 'Устройства', count: overview?.device_count },
    { id: 'events', label: 'Журнал ядра', count: overview?.total_events },
    {
      id: 'alerts',
      label: 'Инциденты',
      count: overview?.active_alerts,
      danger: (overview?.high_critical_alerts ?? 0) > 0,
    },
  ];

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <div className="sidebar-title">CPS SecMon</div>
        <div className="sidebar-subtitle">Мониторинг ИБ КФС</div>
      </div>

      <nav className="sidebar-nav" aria-label="Разделы мониторинга">
        {items.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`nav-item ${active === item.id ? 'active' : ''}`}
            onClick={() => onSelect(item.id)}
          >
            <span>{item.label}</span>
            {item.count !== undefined && (
              <span className={`nav-count ${item.danger ? 'danger' : ''}`}>
                {item.count}
              </span>
            )}
          </button>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div>модуль: cps_secmon.ko</div>
        <div>канал: /dev/cps_secmon</div>
      </div>
    </aside>
  );
}
