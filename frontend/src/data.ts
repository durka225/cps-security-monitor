import { catalog, defaultYaml, parseProfile, policy, security, updateIncidents } from './model';
import type { Driver, Event, Fields, Incident, Monitor, Profile, Scalar, State, Status, Trust } from './model';

interface Sample {
  provider: string;
  event?: string;
  metric?: string;
  fields: Fields;
}
export interface Scenario {
  id: string;
  title: string;
  description: string;
  level: 'low' | 'medium' | 'high' | 'critical';
  samples?: Sample[];
  drops?: number;
}
const evt = (provider: string, event: string, fields: Fields): Sample => ({ provider, event, fields });
const metric = (provider: string, name: string, value: Scalar, fields: Fields = {}): Sample =>
  ({ provider, metric: name, fields: { value, ...fields } });

export const scenarios: Scenario[] = [
  { id: 'usb', title: 'Неизвестное USB-устройство', description: 'Подключение устройства с новым VID и интерфейсом HID.',
    level: 'high', samples: [evt('usb.device', 'add', { name: '1-4', bus: 1, vendor: 0x1209, device: 1, cls: 0, hid: true })] },
  { id: 'pci', title: 'Подключение PCIe', description: 'Новое устройство появляется в инвентаре шины.',
    level: 'high', samples: [evt('pci.device', 'add', { name: '0000:03:00.0', bus: 3, vendor: 0x1b36, device: 1, cls: 0x020000 })] },
  { id: 'i2c', title: 'Неизвестный адрес I²C', description: 'Регистрация клиента на адресе 0x5C.',
    level: 'high', samples: [evt('i2c.device', 'add', { name: 'temp-sensor', adapter: 1, address: 0x5c })] },
  { id: 'spi', title: 'Регистрация SPI-устройства', description: 'Linux регистрирует устройство spi0.2.',
    level: 'medium', samples: [evt('spi.device', 'add', { name: 'spi0.2', bus: 0, chip_select: 2 })] },
  { id: 'module', title: 'Загрузка модуля ядра', description: 'Симуляция переходов coming и live модуля cps_test.',
    level: 'medium', samples: [evt('kernel.module', 'coming', { name: 'cps_test' }), evt('kernel.module', 'live', { name: 'cps_test' })] },
  { id: 'fim', title: 'Изменение файла', description: 'Демонстрационное событие расхождения с эталоном FIM.',
    level: 'medium', samples: [evt('fs.integrity', 'modified', { path: '/etc/cps-monitor/fim-demo/config.json', sha256: '6a8a10c1'.repeat(8) })] },
  { id: 'delete', title: 'Удаление файла', description: 'Модель фиксирует отсутствие файла из исходного снимка.',
    level: 'high', samples: [evt('fs.integrity', 'deleted', { path: '/etc/cps-monitor/fim-demo/notes.txt' })] },
  { id: 'boot', title: 'Отключение Secure Boot', description: 'Проверка безопасности возвращает состояние disabled.',
    level: 'high', samples: [metric('security.boot', 'status', 'disabled')] },
  { id: 'luks', title: 'Незашифрованная rootfs', description: 'В модели цепочка корневого диска без DM-crypt.',
    level: 'critical', samples: [metric('storage.rootfs', 'status', 'disabled')] },
  { id: 'net', title: 'Всплеск сетевого трафика', description: 'Входящая скорость IPv4 выше порога политики.',
    level: 'medium', samples: [metric('net.local', 'rx_bytes_per_sec', 18500000, { family: 4 })] },
  { id: 'ports', title: 'Новый слушающий порт', description: 'Число открытых TCP-портов превышает порог.',
    level: 'medium', samples: [metric('system.metrics', 'ports', 17)] },
  { id: 'csi', title: 'Изменение топологии CSI', description: 'Модель регистрирует новые сущности и связи.',
    level: 'low', samples: [evt('media.topology', 'topology_changed', { name: 'media0', entities: 6, links: 9 })] },
  { id: 'overflow', title: 'Переполнение очереди', description: 'Счётчик потерь растёт, модель помечает канал как неполный.',
    level: 'medium', drops: 37 },
];
scenarios.push({ id: 'complex', title: 'Комплексный сценарий', description: 'USB, модуль ядра, изменение FIM и сетевой всплеск.',
  level: 'critical', samples: scenarios.filter(s => ['usb', 'module', 'fim', 'net'].includes(s.id)).flatMap(s => s.samples ?? []) });

interface DemoSnapshot {
  profile: Profile; yaml: string; events: Event[]; metrics: Event[]; incidents: Incident[]; trust: Trust;
  driver: Driver; lastId: number;
}
const storageKey = 'cps-monitor.demo.v1';
const seedUsb = { name: '1-2', bus: 1, vendor: 0x046d, device: 0xc534, hid: false };
const initialInventory: Record<string, Fields[]> = {
  'usb.device': [seedUsb, { name: 'usb1', bus: 1, vendor: 0x1d6b, device: 2, hid: false }],
  'pci.device': [{ name: '0000:01:00.0', bus: 1, vendor: 0x1af4, device: 0x1041, cls: 0x020000 }],
  'i2c.device': [{ name: 'sensor-a', adapter: 1, address: 0x48 }, { name: 'sensor-b', adapter: 1, address: 0x68 }],
  'spi.device': [{ name: 'spi0.0', bus: 0, chip_select: 0 }],
  'kernel.module': [{ name: 'cps_core' }, { name: 'cps_usb' }, { name: 'cps_pci' }],
  'platform.device': [{ name: 'serial8250', driver: 'serial8250' }],
};

function selects(instance: Profile['monitors'][number], sample: Sample) {
  const provider = catalog.providers.find(item => item.provider === instance.provider);
  return Object.entries(instance.select ?? {}).every(([key, spec]) => {
    const selector = provider?.selectors[key];
    if (spec === '*') return true;
    const values: Scalar[] = Array.isArray(spec) ? spec : [spec];
    if (selector?.type === 'path') {
      const observed = sample.fields.path ??
        (typeof sample.fields.name === 'string' ? '/dev/' + sample.fields.name : null);
      return typeof observed === 'string' && values.some(value => typeof value === 'string' &&
        (observed === value || (key === 'paths' && observed.startsWith(value.replace(/\/+$/, '') + '/'))));
    }
    const field = selector?.field;
    if (!field) return true;
    return values.some(value => {
      const compare = selector.values && typeof value === 'string' ? selector.values[value] : value;
      return sample.fields[field] === compare;
    });
  });
}

function emit(state: DemoSnapshot, sample: Sample, timestamp: number, evaluate = true) {
  let matches = 0;
  for (const m of state.profile.monitors) {
    if (m.provider !== sample.provider || !selects(m, sample)) continue;
    if (sample.event && !m.events?.includes(sample.event)) continue;
    if (sample.metric && !m.metrics?.includes(sample.metric)) continue;
    const e: Event = { ...sample, id: ++state.lastId, monitor_id: m.id, timestamp, source: 'simulation',
      quality: 'ok', generation: 1, sequence: String(state.lastId), boot_id: 'simulation' };
    if (sample.metric) state.metrics.unshift(e);
    else state.events.unshift(e);
    if (evaluate) state.incidents = updateIncidents(e, state.incidents, state.trust);
    ++matches;
  }
  return matches;
}

function seed(yaml = defaultYaml, profile = parseProfile(yaml)): DemoSnapshot {
  const state: DemoSnapshot = { profile, yaml, events: [], metrics: [], incidents: [], trust: structuredClone(policy.trusted),
    lastId: 0, driver: { state: 'running', major: 1, minor: 0, record_size: 256, generation: 1,
      stats: { sequence: '0', queued: 7, dropped: 0, capacity: profile.core?.queue_records ?? 1024 } } };
  const now = Date.now();
  const inbound = [31, 37, 34, 39, 43, 40, 35, 44, 43, 55, 51, 65, 75, 58, 52, 49, 56, 68, 61, 58, 66, 75, 83, 73, 62, 70, 65, 71, 79, 74, 81, 77];
  for (let i = 0; i < inbound.length; i++) {
    const at = now - (inbound.length - 1 - i) * 2 * 60000;
    emit(state, metric('net.local', 'rx_bytes_per_sec', inbound[i] * 1000, { family: 4 }), at, false);
    emit(state, metric('net.local', 'tx_bytes_per_sec', (inbound[i] * .36 + 7 * Math.sin(i)) * 1000 | 0, { family: 4 }), at, false);
    emit(state, metric('system.metrics', 'cpu_percent', 23 + Math.round(9 * Math.sin(i * 1.7)), {}), at, false);
    emit(state, metric('system.metrics', 'ram_bytes', (1.3 + i * .013) * 1024 ** 3 | 0), at, false);
  }
  emit(state, metric('system.metrics', 'temperature_c', 47), now, false);
  emit(state, metric('system.metrics', 'storage_percent', 35), now, false);
  emit(state, metric('security.boot', 'status', 'enabled'), now, false);
  emit(state, metric('storage.rootfs', 'status', 'enabled'), now, false);
  const log: [number, Sample, boolean][] = [
    [2120, evt('pci.device', 'bind', { name: '0000:01:00.0', bus: 1, vendor: 0x1af4, device: 0x1041, cls: 0x020000 }), false],
    [1390, evt('kernel.module', 'live', { name: 'cps_net' }), false],
    [875, evt('i2c.device', 'add', { name: 'sensor-a', adapter: 1, address: 0x48 }), true],
    [524, evt('usb.device', 'add', seedUsb), true],
    [305, evt('fs.integrity', 'modified', { path: '/etc/cps-monitor/fim-demo/config.json', sha256: '4b8ac102'.repeat(8) }), true],
    [125, evt('usb.device', 'add', { name: '1-3', bus: 1, vendor: 0x1209, device: 0x0001, hid: false }), true],
  ];
  for (const [delta, e, enabled] of log) emit(state, e, now - delta * 1000, enabled);
  if (state.driver.stats) state.driver.stats.sequence = String(state.lastId);
  return state;
}

function demoState(state: DemoSnapshot): State {
  const monitors: Monitor[] = state.profile.monitors.map(instance => {
    const unavailable = instance.provider === 'media.topology' && !state.events.some(e => e.provider === 'media.topology');
    const inventory = [...(initialInventory[instance.provider] ?? [])]
      .filter(fields => selects(instance, { provider: instance.provider, fields }));
    for (const e of [...state.events].reverse().filter(e => e.monitor_id === instance.id)) {
      const descriptor = catalog.providers.find(p => p.provider === instance.provider);
      const identity = descriptor?.ui.identity ?? [];
      if (identity.length && (e.event === 'add' || e.event === 'remove' || e.event === 'live' || e.event === 'going')) {
        const existing = inventory.findIndex(item => identity.every(key => item[key] === e.fields[key]));
        if (existing >= 0) inventory.splice(existing, 1);
        if (e.event === 'add' || e.event === 'live') inventory.push(e.fields);
      }
    }
    const snapshot: Record<string, unknown> = {};
    for (const m of state.metrics.filter(e => e.monitor_id === instance.id)) {
      if (m.metric && !Object.hasOwn(snapshot, m.metric)) snapshot[m.metric] = m.fields.value;
    }
    if (instance.provider === 'fs.integrity') {
      snapshot.files = 4;
      snapshot.differences = new Set(state.events.filter(e => e.monitor_id === instance.id).map(e => e.fields.path)).size;
      snapshot.inotify = true;
    }
    if (instance.provider === 'media.topology') {
      const latest = state.events.find(e => e.monitor_id === instance.id);
      if (latest) Object.assign(snapshot, latest.fields);
    }
    return { ...instance, state: unavailable ? 'unavailable' : 'active',
      detail: unavailable ? 'В модели камера пока недоступна' : undefined, inventory, snapshot };
  });
  const scores = security(state.incidents, monitors);
  const system = monitors.find(m => m.provider === 'system.metrics')?.snapshot as Record<string, Scalar> | undefined;
  return { mode: 'demo', catalog, profile: state.profile, monitors, events: state.events, metrics: state.metrics,
    incidents: state.incidents, trust: state.trust, driver: state.driver, security: scores,
    system: system ? { ...system, ram_total_bytes: 8 * 1024 ** 3 } : {},
    health: { profile: state.profile.profile, status: state.driver.stats?.dropped ? 'degraded' : 'ok' } };
}

export interface DataProvider {
  mode: 'demo' | 'live';
  load(): Promise<State>;
  watch(emit: () => void): () => void;
  status(id: number, status: Status): Promise<void>;
  comment(id: number, text: string): Promise<void>;
  queryEvents(filter: { query: string; monitor: number; before: number }): Promise<Event[]>;
  yaml?: () => string;
  setYaml?: (value: string) => void;
  scenario?: (id: string) => number;
  reset?: () => void;
  trust?: (group: string, values: Scalar[]) => void;
}

export function demoProvider(): DataProvider {
  let state: DemoSnapshot;
  try {
    const stored = JSON.parse(localStorage.getItem(storageKey) ?? 'null') as DemoSnapshot | null;
    if (!stored || !Array.isArray(stored.events) || !Array.isArray(stored.metrics) ||
        !Array.isArray(stored.incidents) || !stored.driver?.stats || !Number.isSafeInteger(stored.lastId)) {
      state = seed();
    } else {
      state = { ...stored, profile: parseProfile(stored.yaml) };
      demoState(state);
    }
  } catch {
    state = seed();
  }
  const listeners = new Set<() => void>();
  const save = () => {
    state.events = state.events.slice(0, 1500);
    state.metrics = state.metrics.slice(0, 1500);
    try { localStorage.setItem(storageKey, JSON.stringify(state)); } catch { /* Continue with the in-memory session. */ }
    listeners.forEach(fn => fn());
  };
  return {
    mode: 'demo', load: async () => demoState(state),
    watch(fn) { listeners.add(fn); return () => { listeners.delete(fn); }; },
    async status(id, status) {
      state.incidents = state.incidents.map(item => item.id === id ? { ...item, status } : item); save();
    },
    async comment(id, text) {
      state.incidents = state.incidents.map(item => item.id === id
        ? { ...item, comments: [{ text, timestamp: Date.now() }, ...item.comments].slice(0, 20) } : item);
      save();
    },
    async queryEvents({ query, monitor, before }) {
      return state.events.filter(event => (!monitor || monitor === event.monitor_id) && (!before || event.id < before) &&
        (!query || JSON.stringify(event).toLocaleLowerCase().includes(query.toLocaleLowerCase()))).slice(0, 50);
    },
    yaml: () => state.yaml,
    setYaml(value) {
      const profile = parseProfile(value);
      if (profile.policy !== 'policies/default.yaml') throw new Error('В демо доступна политика policies/default.yaml');
      state = seed(value, profile); save();
    },
    scenario(id) {
      const scenario = scenarios.find(s => s.id === id);
      if (!scenario) throw new Error('Сценарий не найден');
      const now = Date.now();
      let count = 0;
      for (const sample of scenario.samples ?? []) count += emit(state, sample, now);
      const stats = state.driver.stats;
      if (stats) {
        stats.queued = scenario.drops ? stats.capacity : Math.min(stats.capacity, stats.queued + count);
        stats.dropped += scenario.drops ?? 0;
        stats.sequence = String(state.lastId + stats.dropped);
      }
      save();
      return count;
    },
    reset() { state = seed(); save(); },
    trust(group, values) {
      if (!Object.hasOwn(policy.trusted, group)) throw new Error('Неизвестный доверенный набор');
      state.trust = { ...state.trust, [group]: values }; save();
    },
  };
}

async function api<T>(path: string, method = 'GET', body?: object): Promise<T> {
  const result = await fetch('/api' + path, { method, cache: 'no-store', signal: AbortSignal.timeout(6000),
    headers: body ? { 'Content-Type': 'application/json', 'X-CPS-Local': '1' } : undefined,
    body: body ? JSON.stringify(body) : undefined });
  if (!result.ok) throw new Error('Сервер CPS вернул HTTP ' + result.status);
  return result.json() as Promise<T>;
}

export function liveProvider(): DataProvider {
  let catalogCache: State['catalog'] | undefined, profileCache: State['profile'] | undefined;
  let trustCache: Trust | undefined;
  return {
    mode: 'live',
    async load() {
      const [health, monitors, driver, events, metrics, incidents, scores, system] = await Promise.all([
        api<State['health']>('/health'), api<Monitor[]>('/monitors'), api<Driver>('/driver/info'),
        api<Event[]>('/events?limit=50'), api<Event[]>('/metrics?limit=500'), api<Incident[]>('/incidents'),
        api<State['security']>('/security/status'), api<State['system']>('/system'),
      ]);
      [catalogCache, profileCache, trustCache] = await Promise.all([
        catalogCache ?? api<State['catalog']>('/catalog'), profileCache ?? api<State['profile']>('/profile'),
        trustCache ?? api<Trust>('/trusted'),
      ]);
      return { mode: 'live', health, profile: profileCache, catalog: catalogCache, monitors, driver, events, metrics,
        incidents, security: scores, trust: trustCache, system };
    },
    watch(reload) {
      let socket: WebSocket | undefined;
      let stopped = false, retry = 1000;
      let timer: ReturnType<typeof setTimeout>;
      const connect = () => {
        if (stopped) return;
        const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
        socket = new WebSocket(protocol + '//' + location.host + '/ws/events');
        socket.onopen = () => {
          retry = 1000;
          catalogCache = undefined;
          profileCache = undefined;
          trustCache = undefined;
          reload();
        };
        socket.onmessage = () => reload();
        socket.onclose = () => {
          if (stopped) return;
          timer = setTimeout(connect, retry);
          retry = Math.min(15000, retry * 2);
        };
        socket.onerror = () => socket?.close();
      };
      connect();
      const periodic = setInterval(reload, 10000);
      return () => { stopped = true; clearTimeout(timer); clearInterval(periodic); socket?.close(); };
    },
    async status(id, status) { await api('/incidents/' + id, 'PATCH', { status }); },
    async comment(id, text) { await api('/incidents/' + id + '/comments', 'POST', { text }); },
    queryEvents(filter) {
      const parameters = new URLSearchParams({
        q: filter.query, monitor: String(filter.monitor), before: String(filter.before), limit: '50',
      });
      return api<Event[]>('/events?' + parameters.toString());
    },
  };
}
