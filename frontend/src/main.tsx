import { useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import type { FormEvent, ReactNode } from 'react';
import {
  Activity, ArrowDown, ArrowDownToLine, ArrowLeft, ArrowRight, ArrowUpRight, AudioLines, BellRing,
  Cable, Camera, Check, ChevronDown, ChevronRight, CircleAlert, CircuitBoard, ClipboardList, Cpu,
  Database, FileCheck2, FlaskConical, Gauge, GitBranch, HardDrive, LayoutDashboard, LockKeyhole,
  Menu, Network, Play, RotateCcw, Search, Settings2, Shield, ShieldAlert, ShieldCheck, Thermometer,
  Usb, X,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import '@fontsource/ibm-plex-sans/400.css';
import '@fontsource/ibm-plex-sans/500.css';
import '@fontsource/ibm-plex-sans/600.css';
import '@fontsource/ibm-plex-sans/700.css';
import '@fontsource/ibm-plex-mono/400.css';
import '@fontsource/ibm-plex-mono/500.css';
import { demoProvider, liveProvider, scenarios } from './data';
import type { DataProvider } from './data';
import { catalog } from './model';
import type { Event, Fields, Incident, Monitor, Provider, Scalar, Severity, State, Status } from './model';
import './style.css';

const provider = import.meta.env.MODE === 'demo' ? demoProvider() : liveProvider();
const ru = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 1 });
const time = new Intl.DateTimeFormat('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const shortTime = new Intl.DateTimeFormat('ru-RU', { hour: '2-digit', minute: '2-digit' });
const statuses: Record<Status, string> = { new: 'Новый', ack: 'Подтверждён', investigating: 'Расследуется', closed: 'Закрыт' };
const severities: Record<Severity, string> = { info: 'Информация', low: 'Низкий', medium: 'Средний', high: 'Высокий', critical: 'Критический' };
const translations: Record<string, string> = {
  add: 'Устройство подключено', remove: 'Устройство отключено', bind: 'Драйвер привязан',
  unbind: 'Драйвер отвязан', coming: 'Начата загрузка', live: 'Модуль загружен', going: 'Модуль выгружен',
  created: 'Файл создан', modified: 'Файл изменён', deleted: 'Файл удалён', topology_changed: 'Топология изменена',
  enabled: 'Включено', disabled: 'Отключено', unknown: 'Неизвестно', other_dm_crypt: 'DM-crypt', mixed: 'Смешанная цепочка',
};
const icons: Record<string, LucideIcon> = {
  'pci.device': CircuitBoard, 'usb.device': Usb, 'net.local': Network, 'kernel.module': Cpu,
  'i2c.device': Cable, 'spi.device': AudioLines, 'platform.device': CircuitBoard, 'media.topology': Camera,
  'fs.integrity': FileCheck2, 'security.boot': ShieldCheck, 'storage.rootfs': LockKeyhole, 'system.metrics': Gauge,
};
const mainNav = [
  { path: 'overview', label: 'Обзор', icon: LayoutDashboard },
  { path: 'events', label: 'Журнал событий', icon: ClipboardList },
  { path: 'incidents', label: 'Инциденты', icon: ShieldAlert },
  { path: 'driver', label: 'Ядро и провайдеры', icon: Cpu },
];
const toolNav = [
  { path: 'trust', label: 'Доверенные списки', icon: ShieldCheck },
  { path: 'settings', label: 'Профиль и настройки', icon: Settings2 },
  { path: 'architecture', label: 'Архитектура', icon: GitBranch },
];
const stateLabels: Record<string, string> = { active: 'Активен', ready: 'Остановлен', unavailable: 'Недоступен',
  disabled: 'Отключён', running: 'Работает', empty: 'Без профиля', staging: 'Загрузка', mismatch: 'Несовпадение профиля' };
const sourceLabels = { simulation: 'Демо', kernel: 'Ядро', userspace: 'Userspace' };

function fname(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  if (typeof value === 'boolean') return value ? 'Да' : 'Нет';
  if (typeof value === 'number') return ru.format(value);
  return translations[String(value)] ?? String(value);
}
function hex(value: number, width = 4) { return '0x' + value.toString(16).toUpperCase().padStart(width, '0'); }
function bytes(value: unknown): string {
  if (typeof value !== 'number' || value < 0) return '—';
  if (value >= 1024 ** 3) return ru.format(value / 1024 ** 3) + ' ГБ';
  if (value >= 1024 ** 2) return ru.format(value / 1024 ** 2) + ' МБ';
  if (value >= 1024) return ru.format(value / 1024) + ' КБ';
  return ru.format(value) + ' Б';
}
const formatValue = (value: Scalar, spec?: Provider['fields'][string]) =>
  spec?.display === 'hex' && typeof value === 'number' ? hex(value, spec.type === 'u32' ? 6 : 4) : fname(value);

function useRoute() {
  const read = () => location.hash.replace(/^#\/?/, '') || 'overview';
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const update = () => setRoute(read());
    window.addEventListener('hashchange', update);
    return () => window.removeEventListener('hashchange', update);
  }, []);
  return route;
}

function useData(source: DataProvider) {
  const [state, setState] = useState<State>();
  const [failure, setFailure] = useState('');
  useEffect(() => {
    let running = true, task = false, pending = false;
    const update = async () => {
      if (!running) return;
      if (task) { pending = true; return; }
      task = true;
      try {
        const model = await source.load();
        if (running) { setState(model); setFailure(''); }
      } catch (error) {
        if (running) setFailure(error instanceof Error ? error.message : 'Ошибка загрузки');
      } finally {
        task = false;
        if (pending) { pending = false; void update(); }
      }
    };
    void update();
    const stop = source.watch(() => void update());
    return () => { running = false; stop(); };
  }, [source]);
  return { state, failure };
}

function Badge({ tone = 'neutral', children }: { tone?: string; children: ReactNode }) {
  return <span className={'badge ' + tone}><span aria-hidden="true" className="badge-dot" />{children}</span>;
}
function Mark({ icon: Icon, tone = 'teal' }: { icon: LucideIcon; tone?: string }) {
  return <span className={'icon-mark ' + tone}><Icon size={16} strokeWidth={1.8} /></span>;
}
function StatusBadge({ state }: { state: string }) {
  return <Badge tone={state === 'active' || state === 'running' ? 'good' : 'neutral'}>{stateLabels[state] ?? state}</Badge>;
}

function Sidebar({ route, state, mobile, close }: { route: string; state?: State; mobile: boolean; close: () => void }) {
  const available = state?.catalog ?? catalog;
  const item = (path: string, label: string, Icon: LucideIcon, chip?: number, sourceState?: string) =>
    <a key={path} href={'#/' + path} onClick={close} className={'nav-link' + (route === path ? ' selected' : '')}
       aria-current={route === path ? 'page' : undefined}>
      <Icon aria-hidden="true" size={16} strokeWidth={1.75} /><span>{label}</span>
      {!!chip && <span className="nav-chip">{chip}</span>}
      {sourceState && <i className={'nav-status ' + sourceState} aria-label={stateLabels[sourceState] ?? sourceState} />}
    </a>;
  return <aside className={'sidebar ' + (mobile ? 'visible' : '')}>
    <a className="brand" href="#/overview" onClick={close}>
      <span className="brand-mark"><Shield aria-hidden="true" size={25} strokeWidth={1.45} /><Activity aria-hidden="true" size={13} strokeWidth={1.9} /></span>
      <span><strong>CPS Security</strong><small>MONITOR</small></span>
    </a>
    <nav aria-label="Основная навигация" className="nav-content">
      <div className="nav-section"><div className="nav-label">Мониторинг</div>
        {mainNav.map(n => item(n.path, n.label, n.icon, n.path === 'incidents' ? state?.security.open_incidents : undefined))}
      </div>
      <div className="nav-section"><div className="nav-label">Источники</div>
        {(state?.monitors ?? []).map(m => {
          const label = available.providers.find(p => p.provider === m.provider)?.ui.title ?? m.name;
          const distinct = state?.monitors.filter(i => i.provider === m.provider).length !== 1;
          return item('monitor/' + m.id, distinct ? m.name : label, icons[m.provider] ?? Activity, undefined, m.state);
        })}
      </div>
      <div className="nav-section"><div className="nav-label">Управление</div>
        {provider.mode === 'demo' && item('scenarios', 'Симулятор', FlaskConical)}
        {toolNav.map(n => item(n.path, n.label, n.icon))}
      </div>
    </nav>
    <div className="sidebar-foot">
      <div className="workspace-icon"><CircuitBoard size={18} /></div>
      <div><strong>{provider.mode === 'demo' ? 'Демо-стенд' : state?.health.profile ?? 'CPS Monitor'}</strong>
        <small>{provider.mode === 'demo' ? 'Модель Raspberry Pi 5' : 'Локальная система'}</small></div>
    </div>
  </aside>;
}

function RouteTitle({ title, text, children }: { title: string; text?: string; children?: ReactNode }) {
  return <header className="page-heading"><div><h1>{title}</h1>{text && <p>{text}</p>}</div>
    {children && <div className="page-actions">{children}</div>}</header>;
}
function Section({ title, note, action, children, className = '' }: { title: string; note?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={'panel ' + className}><header className="section-heading">
    <div><h2>{title}</h2>{note && <p>{note}</p>}</div>{action}</header>{children}</section>;
}
function download(items: Event[], kind: 'csv' | 'json') {
  const csv = (s: string) => '"' + (/^[=+\-@\t\r]/.test(s) ? "'" : '') + s.replaceAll('"', '""') + '"';
  const body = kind === 'json' ? JSON.stringify(items, null, 2)
    : 'id,timestamp,monitor_id,provider,event,source,quality,fields\r\n' +
    items.map(e => [e.id, new Date(e.timestamp).toISOString(), e.monitor_id, e.provider, e.event ?? '', e.source, e.quality,
      JSON.stringify(e.fields)].map(v => csv(String(v))).join(',')).join('\r\n');
  const url = URL.createObjectURL(new Blob([body], { type: kind === 'json' ? 'application/json' : 'text/csv;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url; link.download = 'cps-events.' + kind; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function Export({ items }: { items: Event[] }) {
  const [open, setOpen] = useState(false);
  return <div className="export-menu">
    <button className="button secondary" onClick={() => setOpen(!open)} aria-expanded={open}>
      <ArrowDownToLine size={15} /> Экспорт <ChevronDown size={13} />
    </button>
    {open && <div className="menu-popover">
      <button onClick={() => { download(items, 'csv'); setOpen(false); }}>Скачать CSV</button>
      <button onClick={() => { download(items, 'json'); setOpen(false); }}>Скачать JSON</button>
    </div>}
  </div>;
}

function ValueCard({ label, Icon, tone, main, suffix, sub, children, className = '' }: {
  label: string; Icon: LucideIcon; tone: string; main: ReactNode; suffix?: string; sub: ReactNode; children?: ReactNode; className?: string;
}) {
  return <article className={'value-card ' + className}>
    <div className="value-label"><Mark icon={Icon} tone={tone} /><span>{label}</span></div>
    <div className="value-main">{main}{suffix && <small>{suffix}</small>}</div>
    <div className="value-sub">{sub}</div>{children}
  </article>;
}
const numberField = (e: Event) => typeof e.fields.value === 'number' ? e.fields.value : 0;
const rate = (n: number) => ru.format(n / 1000) + ' КБ/с';

function TrafficChart({ metrics, mode }: { metrics: Event[]; mode: State['mode'] }) {
  const [range, setRange] = useState(60);
  const [hover, setHover] = useState<number>();
  const canvas = useRef<HTMLCanvasElement>(null);
  const wrap = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState(0);
  const data = useMemo(() => {
    const valid = metrics.filter(m => m.quality === 'ok' && typeof m.fields.value === 'number' &&
      (m.metric === 'rx_bytes_per_sec' || m.metric === 'tx_bytes_per_sec'));
    const end = valid.reduce((latest, m) => Math.max(latest, m.timestamp), 0);
    const start = end - range * 60000;
    const rows = new Map<number, { timestamp: number; rx: number; tx: number }>();
    for (const sample of valid) {
      if (sample.timestamp < start) continue;
      const bucket = Math.floor(sample.timestamp / (mode === 'demo' ? 1000 : 5000)) * (mode === 'demo' ? 1000 : 5000);
      const item = rows.get(bucket) ?? { timestamp: bucket, rx: 0, tx: 0 };
      if (sample.metric === 'rx_bytes_per_sec') item.rx = Math.max(item.rx, numberField(sample));
      else item.tx = Math.max(item.tx, numberField(sample));
      rows.set(bucket, item);
    }
    const ordered = [...rows.values()].sort((a, b) => a.timestamp - b.timestamp);
    return { rows: ordered, start, end };
  }, [metrics, mode, range]);
  useEffect(() => {
    if (!wrap.current) return;
    const resize = new ResizeObserver(items => setSize(items[0].contentRect.width));
    resize.observe(wrap.current);
    return () => resize.disconnect();
  }, []);
  useEffect(() => {
    if (!canvas.current || !size) return;
    const element = canvas.current, height = 201, width = size, dpr = devicePixelRatio || 1;
    element.width = width * dpr; element.height = height * dpr;
    const ctx = element.getContext('2d');
    if (!ctx) return;
    ctx.scale(dpr, dpr);
    const left = 43, right = width - 18, top = 14, bottom = height - 31;
    const max = Math.max(100000, Math.ceil(Math.max(0, ...data.rows.map(r => Math.max(r.rx, r.tx))) / 25000) * 25000);
    const first = data.rows[0]?.timestamp ?? data.start, last = data.rows.at(-1)?.timestamp ?? data.end;
    const start = mode === 'demo' ? data.start : first, end = Math.max(start + 1, last);
    const x = (n: number) => left + (n - start) / (end - start) * (right - left);
    const y = (n: number) => bottom - (n / max) * (bottom - top);
    ctx.font = '10px "IBM Plex Mono", monospace';
    ctx.fillStyle = '#8c9a9d';
    for (let i = 0; i <= 4; i++) {
      const row = top + (bottom - top) * i / 4;
      ctx.strokeStyle = '#293333'; ctx.setLineDash(i === 4 ? [] : [3, 5]);
      ctx.beginPath(); ctx.moveTo(left, row); ctx.lineTo(right, row); ctx.stroke();
      ctx.fillText(String(Math.round(max * (4 - i) / 4000)), 1, row + 3);
    }
    ctx.setLineDash([]);
    for (let i = 0; i <= (width > 460 ? 6 : 3); i++) {
      const fraction = i / (width > 460 ? 6 : 3);
      if (data.end) ctx.fillText(shortTime.format(start + (end - start) * fraction), left + (right - left) * fraction - 13, height - 8);
    }
    if (!data.rows.length) return;
    for (const series of ['tx', 'rx'] as const) {
      ctx.beginPath();
      data.rows.forEach((value, i) => { if (!i) ctx.moveTo(x(value.timestamp), y(value[series])); else ctx.lineTo(x(value.timestamp), y(value[series])); });
      ctx.strokeStyle = series === 'rx' ? '#60d9b4' : '#879fe9'; ctx.lineWidth = 2; ctx.stroke();
      if (series === 'rx') {
        ctx.lineTo(x(last), bottom); ctx.lineTo(x(first), bottom); ctx.closePath();
        const gradient = ctx.createLinearGradient(0, top, 0, bottom);
        gradient.addColorStop(0, 'rgba(80, 207, 165, .20)');
        gradient.addColorStop(1, 'rgba(80, 207, 165, .015)');
        ctx.fillStyle = gradient; ctx.fill();
      }
    }
    if (hover !== undefined && data.rows[hover]) {
      const point = data.rows[hover], xpos = x(point.timestamp), ypos = y(point.rx);
      ctx.strokeStyle = '#97a5a9'; ctx.lineWidth = 1; ctx.setLineDash([3, 4]);
      ctx.beginPath(); ctx.moveTo(xpos, top); ctx.lineTo(xpos, bottom); ctx.stroke();
      ctx.setLineDash([]); ctx.fillStyle = '#60d9b4'; ctx.beginPath(); ctx.arc(xpos, ypos, 4, 0, Math.PI * 2); ctx.fill();
    }
  }, [data, hover, mode, size]);
  const last = data.rows.at(-1);
  const picked = hover !== undefined ? data.rows[hover] : undefined;
  return <Section title="Сетевой трафик" note={mode === 'demo' ? 'Модель · входящая и исходящая скорость' : 'LOCAL_IN / LOCAL_OUT · КБ/с'}
    className="traffic-panel" action={<div className="segments" aria-label="Период графика">
      {[15, 60].map(minutes => <button key={minutes} onClick={() => { setRange(minutes); setHover(undefined); }} aria-pressed={range === minutes}>
        {minutes === 15 ? '15 мин' : '1 ч'}</button>)}
    </div>}>
    <div className="chart-legend">
      <span><i /> Входящий <b>{last ? rate(last.rx) : '—'}</b></span>
      <span><i /> Исходящий <b>{last ? rate(last.tx) : '—'}</b></span>
    </div>
    <div className="chart-wrap" ref={wrap}>
      <canvas ref={canvas} aria-label="График входящей и исходящей скорости в КБ/с" role="img"
        onMouseMove={e => {
          const x = e.clientX - e.currentTarget.getBoundingClientRect().left;
          const ratio = Math.min(1, Math.max(0, (x - 43) / Math.max(1, size - 61)));
          const from = mode === 'demo' ? data.start : data.rows[0]?.timestamp ?? data.start;
          const at = from + ratio * (data.end - from);
          let nearest = 0;
          for (let i = 1; i < data.rows.length; i++)
            if (Math.abs(data.rows[i].timestamp - at) < Math.abs(data.rows[nearest].timestamp - at)) nearest = i;
          setHover(nearest);
        }} onMouseLeave={() => setHover(undefined)} />
      {!last && <p className="chart-empty">Пока нет выборок скорости</p>}
      {picked && <div className="chart-hint">{time.format(picked.timestamp)} · ↓ {rate(picked.rx)} · ↑ {rate(picked.tx)}</div>}
    </div>
  </Section>;
}

function ResourcePanel({ system }: { system: State['system'] }) {
  const ram = system.ram_bytes;
  const total = system.ram_total_bytes;
  const ramPct = typeof ram === 'number' && typeof total === 'number' && total > 0 ? 100 * ram / total : 0;
  const rows = [
    { icon: Cpu, label: 'Процессор', value: system.cpu_percent == null ? '—' : fname(system.cpu_percent) + '%', level: system.cpu_percent, tone: 'teal' },
    { icon: Database, label: 'Память', value: bytes(ram), level: ramPct, tone: 'blue' },
    { icon: Thermometer, label: 'Температура ЦП', value: system.temperature_c == null ? 'Недоступна' : fname(system.temperature_c) + ' °C',
      level: system.temperature_c, tone: 'amber' },
    { icon: HardDrive, label: 'Корневой диск', value: system.storage_percent == null ? '—' : fname(system.storage_percent) + '%',
      level: system.storage_percent, tone: 'teal' },
  ];
  return <Section title="Ресурсы системы" className="resources-panel" action={<Gauge size={17} className="muted" />}>
    <div className="resource-list">{rows.map(row => <div className="resource" key={row.label}>
      <div><row.icon size={14} /><span>{row.label}</span><b>{row.value}</b></div>
      <div className="meter" aria-hidden="true"><span className={row.tone}
        style={{ width: Math.min(100, Math.max(0, typeof row.level === 'number' ? row.level : 0)) + '%' }} /></div>
    </div>)}</div>
  </Section>;
}

function EventTable({ events, state, dense = false }: { events: Event[]; state: State; dense?: boolean }) {
  const [expanded, setExpanded] = useState<number>();
  if (!events.length) return <div className="empty"><ClipboardList size={23} /><strong>Событий пока нет</strong></div>;
  const order = new Map(state.catalog.providers.map(p => [p.provider, p]));
  const table = (e: Event) => {
    const descriptor = order.get(e.provider);
    const identities = descriptor?.ui.identity ?? [];
    const detail = identities.length ? identities.map(key => formatValue(e.fields[key], descriptor?.fields[key])).join(' / ') : '—';
    const title = translations[e.event ?? ''] ?? (e.metric ? descriptor?.metrics[e.metric]?.title ?? e.metric : e.event);
    return { descriptor, detail, title };
  };
  return <div className="table-scroll"><table className={dense ? 'event-table dense' : 'event-table'}>
    <thead><tr><th>Время</th><th>Источник</th><th>Событие</th><th>Объект</th><th>Режим</th></tr></thead>
    <tbody>{events.map(e => {
      const { descriptor, detail, title } = table(e);
      return <EventRow key={e.id} e={e} descriptor={descriptor} detail={detail} title={title ?? 'Событие'}
        open={expanded === e.id} toggle={() => setExpanded(expanded === e.id ? undefined : e.id)} />;
    })}</tbody></table></div>;
}
function EventRow({ e, descriptor, detail, title, open, toggle }: {
  e: Event; descriptor?: Provider; detail: string; title: string; open: boolean; toggle: () => void;
}) {
  const Icon = icons[e.provider] ?? Activity;
  return <><tr>
    <td className="mono">{time.format(e.timestamp)}</td>
    <td><span className="table-provider"><Icon size={15} />{descriptor?.ui.title ?? e.provider}</span></td>
    <td><button className="table-link" onClick={toggle} aria-expanded={open}>{title}<ChevronRight size={13} className={open ? 'rotated' : ''} /></button></td>
    <td className="mono object-cell" title={detail}>{detail}</td>
    <td><Badge tone={e.source === 'simulation' ? 'sim' : 'neutral'}>{sourceLabels[e.source]}</Badge></td>
  </tr>{open && <tr className="expand-row"><td colSpan={5}>
    <div className="event-details">
      {Object.entries(e.fields).map(([field, value]) => <div key={field}><span>{descriptor?.fields[field]?.title ?? field}</span>
        <strong className="mono">{formatValue(value, descriptor?.fields[field])}</strong></div>)}
      <div><span>Качество</span><strong>{e.quality === 'ok' ? 'Доступно' : 'Недоступно'}</strong></div>
      {e.sequence && <div><span>Последовательность</span><strong className="mono">{e.sequence}</strong></div>}
      {!!e.sequence_gap && <div><span>Пропущено</span><strong>{e.sequence_gap}</strong></div>}
    </div>
  </td></tr>}</>;
}

function Overview({ state }: { state: State }) {
  const unavailable = state.monitors.filter(item => item.state === 'unavailable').length;
  const high = state.incidents.filter(item => item.status !== 'closed' && (item.severity === 'high' || item.severity === 'critical')).length;
  const { security: safety, driver } = state;
  return <>
    <RouteTitle title="Обзор безопасности" text="Состояние системы, источников событий и активных угроз">
      <Export items={state.events} />
      {state.mode === 'demo' && <a className="button primary" href="#/scenarios"><Play size={15} /> Симулятор</a>}
    </RouteTitle>
    <div className="cards">
      <ValueCard label="Индекс безопасности" Icon={ShieldCheck} tone="teal" main={safety.score} suffix="/ 100"
        sub={<><i className="circle teal" />Эвристическая оценка</>} className="score-card">
        <a className="score-ring" href="#/incidents" style={{ background: 'conic-gradient(var(--mint) ' + safety.score + '%, #304541 0)' }}
          aria-label="Открыть инциденты"><span><Shield size={22} strokeWidth={1.35} /></span></a>
      </ValueCard>
      <ValueCard label="Полнота наблюдения" Icon={Activity} tone="blue" main={safety.coverage} suffix="%"
        sub={<>{safety.observed} из {safety.required} обязательных{unavailable > 0 && <span className="muted"> · {unavailable} недост.</span>}</>}>
        <div className="card-meter" aria-hidden="true">{Array.from({ length: 10 }, (_, n) =>
          <span key={n} className={n < Math.round(safety.coverage / 10) ? 'covered' : ''} />)}</div>
      </ValueCard>
      <ValueCard label="Открытые инциденты" Icon={ShieldAlert} tone="amber" main={safety.open_incidents}
        sub={<><i className="circle amber" />{high} высокого риска</>}>
        <a href="#/incidents" className="card-corner" aria-label="Перейти к инцидентам"><ArrowUpRight size={16} /></a>
      </ValueCard>
      <ValueCard label="Модуль ядра" Icon={Cpu} tone="teal" main={stateLabels[driver.state] ?? driver.state}
        sub={<><i className={'circle ' + (driver.state === 'running' ? 'teal' : 'amber')} />
          {driver.major !== undefined ? 'UAPI v' + driver.major + '.' + driver.minor + ' · потери ' + (driver.stats?.dropped ?? 0) : 'Канал данных недоступен'}</>}
        className="driver-card"><a href="#/driver" className="card-corner" aria-label="Открыть состояние драйвера"><ArrowUpRight size={16} /></a></ValueCard>
    </div>
    <div className="chart-grid"><TrafficChart metrics={state.metrics} mode={state.mode} /><ResourcePanel system={state.system} /></div>
    <Section className="events-panel" title="Последние события" note="Аппаратные и системные источники"
      action={<a className="text-link" href="#/events">Весь журнал <ArrowRight size={15} /></a>}>
      <EventTable events={state.events.slice(0, 6)} state={state} dense />
    </Section>
  </>;
}

function Journal({ state }: { state: State }) {
  const [query, setQuery] = useState('');
  const [monitor, setMonitor] = useState(0);
  const [cursors, setCursors] = useState([0]);
  const [events, setEvents] = useState(state.events);
  const [error, setError] = useState('');
  const before = cursors.at(-1) ?? 0;
  const latestId = state.events[0]?.id;
  useEffect(() => {
    let active = true;
    const timer = setTimeout(() => {
      provider.queryEvents({ query, monitor, before }).then(rows => {
        if (active) { setEvents(rows); setError(''); }
      }).catch(e => { if (active) setError(e.message); });
    }, query ? 180 : 0);
    return () => { active = false; clearTimeout(timer); };
  }, [query, monitor, before, latestId]);
  return <><RouteTitle title="Журнал событий" text="Данные источников CPS с фильтрацией по монитору"><Export items={events} /></RouteTitle>
    <Section title="События" action={<span className="muted mono">{events.length} на странице</span>}>
      <div className="filters">
        <label className="search"><Search size={16} /><input placeholder="Поиск по событиям" aria-label="Поиск по событиям" value={query} maxLength={128}
          onChange={e => { setQuery(e.target.value); setCursors([0]); }} /></label>
        <select aria-label="Монитор" value={monitor} onChange={e => { setMonitor(Number(e.target.value)); setCursors([0]); }}>
          <option value="0">Все мониторы</option>{state.monitors.map(m => <option key={m.id} value={m.id}>{m.name}</option>)}
        </select>
      </div>
      {error && <p role="alert" className="form-message bad">{error}</p>}
      <EventTable events={events} state={state} />
      <div className="pager">
        <button className="button secondary" disabled={cursors.length < 2} onClick={() => setCursors(cursors.slice(0, -1))}><ArrowLeft size={14} /> Назад</button>
        <span className="mono muted">Стр. {cursors.length}</span>
        <button className="button secondary" disabled={events.length < 50} onClick={() => setCursors([...cursors, events.at(-1)!.id])}>
          Далее <ArrowRight size={14} /></button>
      </div>
    </Section></>;
}

function IncidentPage({ state }: { state: State }) {
  const [filter, setFilter] = useState('open');
  const [selected, setSelected] = useState<number>();
  const [comment, setComment] = useState('');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const items = state.incidents.filter(i => filter === 'all' || (filter === 'open' ? i.status !== 'closed' : i.status === 'closed'))
    .sort((a, b) => b.last_seen - a.last_seen);
  const incident = state.incidents.find(i => i.id === selected);
  const operation = async (fn: () => Promise<void>) => {
    setSaving(true); setError('');
    try { await fn(); } catch (err) { setError(err instanceof Error ? err.message : 'Ошибка сохранения'); }
    finally { setSaving(false); }
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (incident && comment.trim()) void operation(async () => { await provider.comment(incident.id, comment.trim()); setComment(''); });
  };
  return <><RouteTitle title="Инциденты" text="Совпадения с правилами и ход расследования" />
    <div className="incident-grid">
      <Section title="Список инцидентов" action={<select aria-label="Статус инцидентов" value={filter} onChange={e => setFilter(e.target.value)}>
        <option value="open">Открытые</option><option value="all">Все</option><option value="closed">Закрытые</option>
      </select>}>
        {items.length > 0 ? <div className="incident-list">{items.map(i => <button className={'incident-item ' + (selected === i.id ? 'chosen' : '')}
          key={i.id} onClick={() => { setSelected(i.id); setComment(''); setError(''); }}>
          <Mark icon={ShieldAlert} tone={i.severity === 'high' || i.severity === 'critical' ? 'red' : 'amber'} />
          <span><strong>{i.title}</strong><small>{i.rule_id} · {statuses[i.status]} · {time.format(i.last_seen)}</small></span>
          <Badge tone={i.severity}>{severities[i.severity]}</Badge>
        </button>)}</div> : <div className="empty"><ShieldCheck size={25} /><strong>Нет инцидентов с таким статусом</strong></div>}
      </Section>
      <Section title={incident ? 'Карточка инцидента' : 'Расследование'}>
        {incident ? <div className="panel-body">
          <h3>{incident.title}</h3>
          <div className="details-items"><span>Повторения <b>{incident.count}</b></span>
            <span>Первое событие <b>{time.format(incident.first_seen)}</b></span></div>
          <label className="field-label">Статус<select value={incident.status} disabled={saving}
            onChange={e => void operation(() => provider.status(incident.id, e.target.value as Status))}>
            {Object.entries(statuses).map(([key, text]) => <option key={key} value={key}>{text}</option>)}
          </select></label>
          <form onSubmit={submit} className="form-stack">
            <label className="field-label">Комментарий<textarea value={comment} onChange={e => setComment(e.target.value)} maxLength={1000} rows={3} /></label>
            <button type="submit" className="button primary" disabled={!comment.trim() || saving}>Сохранить комментарий</button>
          </form>
          {error && <p role="alert" className="form-message bad">{error}</p>}
          {incident.comments.map((note, i) => <div className="comment" key={i}><span>{time.format(note.timestamp)}</span><p>{note.text}</p></div>)}
        </div> : <div className="empty"><BellRing size={23} /><strong>Выберите инцидент</strong></div>}
      </Section>
    </div>
    <Section title="Расчёт индекса" note={'Индекс ' + state.security.score + ' / 100'} className="space-top">
      <div className="penalties">{state.security.penalties.length ? state.security.penalties.map((item, i) => <div key={i}>
        <span>{item.title}</span><b className="mono">−{item.points}</b></div>) : <p className="muted">Штрафов в текущем профиле нет</p>}</div>
    </Section></>;
}

function DriverPage({ state }: { state: State }) {
  const driver = state.driver;
  return <><RouteTitle title="Ядро и провайдеры" text="Состояние транспорта, экземпляров и очереди данных" />
    <div className="cards">
      <ValueCard label="Состояние" Icon={Cpu} tone="teal" main={stateLabels[driver.state] ?? driver.state}
        sub={state.mode === 'demo' ? 'Модель драйвера' : driver.detail ?? 'Активный профиль'} className="driver-card" />
      <ValueCard label="Версия ABI" Icon={CircuitBoard} tone="blue" main={driver.major !== undefined ? driver.major + '.' + driver.minor : '—'}
        sub={driver.record_size ? driver.record_size + ' байт на запись' : 'Размер записи неизвестен'} />
      <ValueCard label="Очередь FIFO" Icon={Database} tone="blue" main={fname(driver.stats?.queued)}
        sub={driver.stats ? 'Ёмкость ' + driver.stats.capacity : 'Счётчики недоступны'} />
      <ValueCard label="Потери" Icon={CircleAlert} tone="amber" main={fname(driver.stats?.dropped)}
        sub={'Поколение ' + fname(driver.generation)} />
    </div>
    <Section title="Экземпляры мониторинга" note={'Профиль ' + state.profile.profile}>
      <div className="table-scroll"><table><thead><tr><th>Экземпляр</th><th>Уровень наблюдения</th><th>ID</th><th>Состояние</th></tr></thead>
        <tbody>{state.monitors.map(m => {
          const spec = state.catalog.providers.find(p => p.provider === m.provider);
          return <tr key={m.id}><td><a href={'#/monitor/' + m.id} className="text-link">{m.name}</a></td><td>{spec?.ui.level ?? '—'}</td>
            <td className="mono">{m.id}</td><td><StatusBadge state={m.state} /></td></tr>;
        })}</tbody></table></div>
    </Section></>;
}

const snapshotLabels: Record<string, string> = {
  files: 'Файлов в снимке', missing_paths: 'Недоступные пути', differences: 'Расхождения', inotify: 'inotify',
  status: 'Состояние проверки', entities: 'Сущности', links: 'Связи', version: 'Версия топологии',
  ram_total_bytes: 'Всего памяти', name: 'Устройство', link_speed: 'Скорость линии', link_width: 'Ширина линии',
};
function MonitorPage({ monitor, state }: { monitor: Monitor; state: State }) {
  const descriptor = state.catalog.providers.find(p => p.provider === monitor.provider);
  const events = state.events.filter(e => e.monitor_id === monitor.id);
  const metrics = state.metrics.filter(e => e.monitor_id === monitor.id);
  const inventory = monitor.inventory ?? [];
  const columns = [...new Set(inventory.flatMap(item => Object.keys(item)))];
  const snapshot = Object.entries(monitor.snapshot ?? {}).filter(([, value]) => typeof value !== 'object' || value === null);
  return <>
    <RouteTitle title={descriptor?.ui.title ?? monitor.name} text={descriptor?.ui.description}>
      <StatusBadge state={monitor.state} />
    </RouteTitle>
    <Section title="Источник" note={monitor.detail || undefined}>
      <div className="panel-body details-items">
        <span>Экземпляр <b>{monitor.name}</b></span><span>ID <b className="mono">{monitor.id}</b></span>
        <span>Уровень <b>{descriptor?.ui.level ?? '—'}</b></span>
        <span>Период <b>{monitor.interval_ms ?? state.profile.core?.default_interval_ms ?? 1000} мс</b></span>
      </div>
    </Section>
    {monitor.provider === 'net.local' && <div className="space-top"><TrafficChart metrics={metrics} mode={state.mode} /></div>}
    {monitor.provider === 'system.metrics' && <div className="space-top"><ResourcePanel system={state.system} /></div>}
    {(snapshot.length > 0 || (monitor.metrics?.length ?? 0) > 0) && <Section className="space-top" title="Наблюдения">
      <dl className="observations">{[...new Set([...snapshot.map(([key]) => key), ...(monitor.metrics ?? [])])].map(key => {
        const sample = metrics.find(e => e.metric === key);
        const spec = descriptor?.metrics[key];
        const value = monitor.snapshot?.[key] ?? sample?.fields.value;
        return <div key={key}><dt>{spec?.title ?? snapshotLabels[key] ?? key}</dt>
          <dd>{spec?.unit === 'Б' ? bytes(value) : fname(value)}{value != null && spec?.unit && spec.unit !== 'Б' ? ' ' + spec.unit : ''}</dd></div>;
      })}</dl>
    </Section>}
    {columns.length > 0 && <Section className="space-top" title="Инвентарь">
      <div className="table-scroll"><table><thead><tr>{columns.map(key => <th key={key}>{descriptor?.fields[key]?.title ?? snapshotLabels[key] ?? key}</th>)}</tr></thead>
        <tbody>{inventory.map((item, index) => <tr key={index}>{columns.map(key => <td key={key} className="mono">
          {formatValue(item[key], descriptor?.fields[key])}</td>)}</tr>)}</tbody></table></div>
    </Section>}
    {!!monitor.events?.length && <Section className="space-top" title="События"><EventTable events={events} state={state} /></Section>}
  </>;
}

const trustLabels: Record<string, string> = {
  'pci-vendors': 'Производители PCIe', 'usb-vendors': 'Производители USB', 'i2c-addresses': 'Адреса I²C', modules: 'Модули ядра',
};
function TrustPage({ state }: { state: State }) {
  const [group, setGroup] = useState('usb-vendors');
  const [field, setField] = useState('');
  const [error, setError] = useState('');
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!provider.trust) return;
    const text = field.trim();
    const value = group === 'modules' ? text : (/^(0x[0-9a-f]{1,4}|[0-9]{1,5})$/i.test(text) ? Number(text) : NaN);
    const old = state.trust[group] ?? [];
    if (!text || (typeof value === 'number' && (!Number.isInteger(value) || value > (group === 'i2c-addresses' ? 1023 : 65535))) ||
      (group === 'modules' && !/^[a-zA-Z0-9_-]{1,64}$/.test(text))) { setError('Проверьте значение для выбранного набора'); return; }
    if (old.includes(value) || old.length >= 32) { setError('Значение уже существует или набор заполнен'); return; }
    provider.trust(group, [...old, value]); setField(''); setError('');
  };
  return <><RouteTitle title="Доверенные списки" text={state.mode === 'demo' ? 'Изменения применяются к новым сценариям в этом браузере.' : 'Списки из активной локальной политики.'} />
    <div className="trust-grid">{Object.entries(state.trust).map(([key, values]) => <Section key={key} title={trustLabels[key] ?? key}>
      <div className="trust-values">{values.length ? values.map((value, i) => <span className="trust-value mono" key={i}>
        {typeof value === 'number' ? hex(value, key === 'i2c-addresses' ? 2 : 4) : fname(value)}
        {provider.trust && <button className="icon-button" aria-label={'Удалить ' + value} onClick={() => provider.trust?.(key, values.filter(v => v !== value))}><X size={14} /></button>}
      </span>) : <span className="muted">Список пуст</span>}</div>
    </Section>)}</div>
    {provider.trust && <Section title="Добавить значение" className="space-top">
      <form className="panel-body inline-form" onSubmit={submit}>
        <label className="field-label">Набор<select value={group} onChange={e => { setGroup(e.target.value); setError(''); }}>
          {Object.keys(state.trust).map(key => <option key={key} value={key}>{trustLabels[key] ?? key}</option>)}</select></label>
        <label className="field-label">Значение<input value={field} onChange={e => setField(e.target.value)} placeholder={group === 'modules' ? 'cps_test' : '0x1209'} maxLength={64} /></label>
        <button className="button primary" type="submit">Добавить</button>
      </form>{error && <p className="form-message bad" role="alert">{error}</p>}
    </Section>}
  </>;
}

function SettingsPage({ state }: { state: State }) {
  const [yaml, setYaml] = useState(() => provider.yaml?.() ?? JSON.stringify(state.profile, null, 2));
  const [result, setResult] = useState<{ ok: boolean; label: string }>();
  const [reset, setReset] = useState(false);
  const apply = () => {
    try { provider.setYaml?.(yaml); setResult({ ok: true, label: 'Профиль применён. Данные демо пересозданы.' }); }
    catch (e) { setResult({ ok: false, label: e instanceof Error ? e.message : 'Неверный профиль' }); }
  };
  return <><RouteTitle title="Профиль и настройки" text={state.mode === 'demo' ? 'Профиль CPS v1 в YAML для симулятора' : 'Применённый профиль CPS v1'} />
    <Section title="Профиль" note={state.mode === 'demo' ? 'Применение нового профиля пересоздаёт данные текущего сеанса.' : 'Для изменения используйте cpsctl на хосте.'}>
      <div className="panel-body form-stack">
        <textarea className="code-editor" aria-label="Профиль YAML" value={provider.yaml ? yaml : JSON.stringify(state.profile, null, 2)}
          onChange={e => { setYaml(e.target.value); setResult(undefined); }} readOnly={!provider.setYaml} rows={19} spellCheck={false} />
        {result && <p role="status" className={'form-message ' + (result.ok ? 'ok' : 'bad')}>{result.label}</p>}
        {provider.setYaml && <div className="actions"><button className="button primary" onClick={apply}><Check size={16} /> Применить YAML</button>
          <button className="button secondary" onClick={() => setYaml(provider.yaml?.() ?? yaml)}><RotateCcw size={15} /> Отменить правки</button></div>}
      </div>
    </Section>
    {provider.reset && <Section title="Данные демо" className="space-top"><div className="panel-body">
      {reset ? <div className="actions">
        <span>Восстановить исходный профиль и сценарии?</span>
        <button className="button secondary" onClick={() => setReset(false)}>Отмена</button>
        <button className="button primary" onClick={() => { provider.reset?.(); setYaml(provider.yaml?.() ?? ''); setReset(false); setResult(undefined); }}>Восстановить</button>
      </div> : <button className="button secondary" onClick={() => setReset(true)}><RotateCcw size={15} /> Сбросить демо</button>}
    </div></Section>}
  </>;
}

function ScenariosPage() {
  const [message, setMessage] = useState('');
  return <><RouteTitle title="Симулятор" text="Сценарии создают модельные события и применяют политику текущего профиля." />
    {message && <div className="notice" role="status"><Check size={17} /><span>{message}</span><a className="text-link" href="#/incidents">Инциденты <ArrowRight size={14} /></a></div>}
    <div className="scenario-grid">{scenarios.map(s => <article className="panel scenario-card" key={s.id}>
      <div className="scenario-top"><Mark icon={s.samples?.length ? icons[s.samples[0].provider] ?? FlaskConical : Database} tone="teal" />
        <Badge tone={s.level}>{severities[s.level]}</Badge></div>
      <h2>{s.title}</h2><p>{s.description}</p>
      <button className="button secondary" onClick={() => {
        const emitted = provider.scenario?.(s.id) ?? 0;
        setMessage(s.drops ? s.title + ' · потери +' + s.drops : s.title + ' · наблюдений: ' + emitted);
      }}><Play size={14} /> Запустить</button>
    </article>)}</div></>;
}

function Architecture({ state }: { state: State }) {
  const diagram = [
    [CircuitBoard, 'Источники', 'Linux bus, Netfilter, Media Controller, procfs и FIM'],
    [Cpu, 'Транспорт', 'Реестр LKM, CPSB v1, FIFO и /dev/cps_monitor'],
    [ShieldCheck, 'Анализ', 'libcpsmonitor, правила и инциденты в SQLite'],
    [LayoutDashboard, 'Представление', 'Drogon REST / WebSocket и React'],
  ] as const;
  return <><RouteTitle title="Архитектура CPS" text="Путь события от источника до журнала и инцидента" />
    <div className="architecture">{diagram.map(([Icon, title, text], idx) => <article key={title} className="panel scenario-card">
      <Mark icon={Icon} /><h2>{title}</h2><p>{text}</p>{idx < diagram.length - 1 && <ArrowDown size={18} className="arch-arrow" />}
    </article>)}</div>
    <Section title="Границы наблюдения" className="space-top">
      <div className="panel-body prose"><p>PCIe, I²C и SPI отражают регистрацию устройств в Linux. Media Controller показывает доступную топологию CSI. Сетевой провайдер считает локальные пакеты без их содержимого.</p>
        <p>Профиль описывает экземпляры, параметры и подписки. Администратор компилирует профиль и управляет драйвером через CPS CLI.</p>
        <p>{state.mode === 'demo' ? 'Этот браузерный стенд моделирует события, инциденты, очередь и аппаратные проверки.' :
          'Статус «Недоступен» отражает отсутствие источника, прав или данных проверки.'}</p>
      </div>
    </Section></>;
}

function App() {
  const route = useRoute();
  const { state, failure } = useData(provider);
  const [mobile, setMobile] = useState(false);
  const monitorId = route.startsWith('monitor/') ? Number(route.split('/')[1]) : 0;
  const monitor = state?.monitors.find(m => m.id === monitorId);
  const title = mainNav.find(n => n.path === route)?.label ?? toolNav.find(n => n.path === route)?.label ??
    (monitor ? state?.catalog.providers.find(p => p.provider === monitor.provider)?.ui.title : route === 'scenarios' ? 'Симулятор' : 'Мониторинг');
  useEffect(() => { window.scrollTo({ top: 0 }); }, [route]);
  const content = () => {
    if (!state) return <div className="empty boot-empty">{failure ? <CircleAlert size={27} /> : <Activity size={27} />}
      <strong>{failure || 'Загрузка мониторинга'}</strong>{failure && <button className="button secondary" onClick={() => location.reload()}>Повторить</button>}</div>;
    if (route === 'overview') return <Overview state={state} />;
    if (route === 'events') return <Journal state={state} />;
    if (route === 'incidents') return <IncidentPage state={state} />;
    if (route === 'driver') return <DriverPage state={state} />;
    if (route === 'scenarios' && state.mode === 'demo') return <ScenariosPage />;
    if (route === 'settings') return <SettingsPage state={state} />;
    if (route === 'trust') return <TrustPage state={state} />;
    if (route === 'architecture') return <Architecture state={state} />;
    if (monitor) return <MonitorPage key={monitor.id} monitor={monitor} state={state} />;
    return <div className="empty"><Search size={25} /><strong>Раздел не найден</strong><a className="text-link" href="#/overview">К обзору</a></div>;
  };
  return <div className="app">
    <Sidebar route={route} state={state} mobile={mobile} close={() => setMobile(false)} />
    {mobile && <button className="backdrop" onClick={() => setMobile(false)} aria-label="Закрыть меню" />}
    <div className="app-main">
      <div className="topbar"><div className="breadcrumbs">
        <button className="button secondary menu-toggle" aria-label="Открыть меню" aria-expanded={mobile} onClick={() => setMobile(!mobile)}><Menu size={19} /></button>
        <span>Центр мониторинга</span><ChevronRight size={13} /><strong>{title}</strong>
      </div><div className="top-status">
        {state && <span className="top-health"><i className={'circle ' + (state.health.status === 'ok' ? 'teal' : 'amber')} />
          {state.health.status === 'ok' ? 'Сбор активен' : 'Ограниченный сбор'}</span>}
        <Badge tone={provider.mode === 'demo' ? 'sim' : 'good'}>{provider.mode === 'demo' ? 'ДЕМО-РЕЖИМ' : 'LIVE'}</Badge>
      </div></div>
      <main>
        {failure && state && <div role="alert" className="notice error"><CircleAlert size={17} /> {failure} · показан последний снимок</div>}
        {content()}
        <footer><span>CPS Security Monitor</span><span>{provider.mode === 'demo' ? 'Данные симуляции' : 'Локальный мониторинг'} · {state?.profile.profile ?? 'CPS v1'}</span></footer>
      </main>
    </div>
  </div>;
}

createRoot(document.getElementById('root')!).render(<App />);
