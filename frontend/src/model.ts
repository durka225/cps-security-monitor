import { isAlias, isMap, isSeq, parseDocument, visit } from 'yaml';
import catalogJson from '../../shared/catalog.json';
import policyText from '../../policies/default.yaml?raw';
import profileText from '../../profiles/demo.yaml?raw';

export type Scalar = string | number | boolean | null;
export type Fields = Record<string, Scalar>;
export type Status = 'new' | 'ack' | 'investigating' | 'closed';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type Source = 'simulation' | 'kernel' | 'userspace';
export type Mode = 'demo' | 'live';
export type InstanceState = 'active' | 'ready' | 'unavailable' | 'disabled';
export interface Event {
  id: number;
  timestamp: number;
  provider: string;
  monitor_id: number;
  event?: string;
  metric?: string;
  fields: Fields;
  sequence?: string | null;
  monotonic_ns?: string;
  sequence_gap?: number;
  generation?: number;
  boot_id?: string;
  source: Source;
  quality: 'ok' | 'unavailable';
}
export interface Instance {
  id: number;
  name: string;
  provider: string;
  required: boolean;
  select?: Record<string, Scalar | Scalar[]>;
  events?: string[];
  metrics?: string[];
  interval_ms?: number;
}
export interface Monitor extends Instance {
  state: InstanceState;
  detail?: string;
  snapshot?: Record<string, unknown> | null;
  inventory?: Fields[];
}
export interface Profile {
  schema: 'cps.monitor/v1';
  profile: string;
  core?: { queue_records?: number; default_interval_ms?: number };
  policy: string;
  monitors: Instance[];
}
export interface Selector {
  id: number;
  type: string;
  field?: string;
  min?: number;
  max?: number;
  max_bytes?: number;
  list?: boolean;
  wildcard?: boolean;
  values?: Record<string, number>;
  pattern?: string;
}
export interface Provider {
  id: number;
  provider: string;
  space: 'kernel' | 'userspace';
  module?: string;
  ui: { title: string; description: string; identity: string[]; level: string };
  fields: Record<string, { id: number; type: string; title: string; display?: string }>;
  selectors: Record<string, Selector>;
  events: Record<string, { id: number; fields: string[] }>;
  metrics: Record<string, { id: number; title: string; unit: string; type: string }>;
}
export interface Catalog { schema: string; hash: string; providers: Provider[] }
export const catalog = catalogJson as unknown as Catalog;

export interface Driver {
  state: string;
  detail?: string;
  generation?: number;
  major?: number;
  minor?: number;
  record_size?: number;
  stats?: { sequence: string; queued: number; dropped: number; capacity: number };
}
export interface Incident {
  id: number;
  monitor_id: number;
  rule_id: string;
  severity: Severity;
  title: string;
  status: Status;
  count: number;
  identity?: string;
  first_seen: number;
  last_seen: number;
  comments: { text: string; timestamp: number }[];
}
export interface Security {
  score: number;
  coverage: number;
  required: number;
  observed: number;
  open_incidents: number;
  penalties: { title: string; points: number }[];
}
export interface State {
  mode: Mode;
  health: { status: string; profile: string; storage?: string; storage_detail?: string; decode_errors?: number };
  profile: Profile;
  catalog: Catalog;
  monitors: Monitor[];
  driver: Driver;
  events: Event[];
  metrics: Event[];
  incidents: Incident[];
  security: Security;
  trust: Trust;
  system: Record<string, Scalar>;
}
interface Predicate { field: string; op: string; value?: Scalar | Scalar[] }
interface Rule {
  id: string;
  match: { provider: string; event?: string; metric?: string; monitor?: number; where?: Predicate[] };
  severity: Severity;
  title: string;
  dedup_ms: number;
}
export type Trust = Record<string, Scalar[]>;
export const policy = JSON.parse(policyText) as { schema: string; rules: Rule[]; trusted: Trust };
export const defaultYaml = profileText;

const own = (value: object, key: string) => Object.hasOwn(value, key);
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const sized = (v: unknown, limit: number): v is string =>
  typeof v === 'string' && v.length > 0 && !v.includes('\0') && new TextEncoder().encode(v).length <= limit;
const int = (v: unknown, min: number, max: number): v is number =>
  typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max;
function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}
function keys(v: unknown, allowed: string[], label: string): asserts v is Record<string, unknown> {
  check(object(v), label + ' должен быть объектом');
  for (const key of Object.keys(v)) check(allowed.includes(key), label + ' · неизвестное поле ' + key);
}
function validateSelector(input: unknown, spec: Selector, label: string) {
  if (input === '*' && spec.wildcard) return;
  const list = Array.isArray(input) ? input : [input];
  check((!Array.isArray(input) || spec.list) && list.length > 0 && list.length <= 32 &&
    new Set(list.map(item => JSON.stringify(item))).size === list.length, 'Неверный список ' + label);
  for (const value of list) {
    if (spec.type === 'path') {
      check(sized(value, spec.max_bytes ?? 4096) && value.startsWith('/') && value !== '/' &&
        !value.split('/').some(part => part === '.' || part === '..') &&
        (!spec.pattern || new RegExp(spec.pattern).test(value)), 'Неверный путь в ' + label);
    } else if (spec.type === 'enum') {
      check(typeof value === 'string' && own(spec.values ?? {}, value), 'Неверное значение ' + label);
    } else {
      check(int(value, spec.min ?? 0, spec.max ?? (spec.type === 'u16' ? 65535 : 4294967295)),
        'Значение вне диапазона ' + label);
    }
  }
}

export function parseProfile(text: string): Profile {
  check(new TextEncoder().encode(text).length <= 262144, 'Размер YAML превышает 256 КиБ');
  const doc = parseDocument(text, { uniqueKeys: true, version: '1.2', schema: 'core' });
  check(!doc.errors.length && !doc.warnings.length, (doc.errors[0] ?? doc.warnings[0])?.message ?? 'Неверный YAML');
  check(!doc.directives?.yaml.explicit && !Object.keys(doc.directives?.tags ?? {}).some(it => it !== '!!'),
    'Директивы YAML запрещены');
  visit(doc, (_key, node, path) => {
    check(!isAlias(node) && !(node && typeof node === 'object' && 'anchor' in node && node.anchor) &&
      !(node && typeof node === 'object' && 'tag' in node && node.tag) && path.filter(item => isMap(item) || isSeq(item)).length <= 12,
      'Aliases, anchors, явные теги и глубина больше 12 запрещены');
  });
  const result: unknown = doc.toJS({ maxAliasCount: 0 });
  keys(result, ['schema', 'profile', 'core', 'policy', 'monitors'], 'Профиль');
  check(result.schema === 'cps.monitor/v1' && typeof result.profile === 'string' &&
    /^[a-zA-Z0-9_-]{1,64}$/.test(result.profile), 'Неверная версия или имя профиля');
  check(typeof result.policy === 'string' && /^policies\/[A-Za-z0-9_-]+\.(yaml|json)$/.test(result.policy),
    'Некорректный локальный путь политики');
  if (result.core !== undefined) {
    keys(result.core, ['queue_records', 'default_interval_ms'], 'core');
    const queue = result.core.queue_records;
    check(queue === undefined || [64, 128, 256, 512, 1024, 2048, 4096].some(v => v === queue),
      'queue_records должен быть степенью двойки от 64 до 4096');
    check(result.core.default_interval_ms === undefined || int(result.core.default_interval_ms, 250, 60000),
      'Интервал core должен быть от 250 до 60 000 мс');
  }
  check(Array.isArray(result.monitors) && result.monitors.length > 0 && result.monitors.length <= 64,
    'Требуется от 1 до 64 мониторов');
  const ids = new Set<number>();
  const names = new Set<string>();
  for (const value of result.monitors) {
    keys(value, ['id', 'name', 'provider', 'required', 'select', 'events', 'metrics', 'interval_ms'], 'Монитор');
    check(int(value.id, 1, 4294967295) && sized(value.name, 64) && typeof value.required === 'boolean',
      'Неверный ID, имя или required монитора');
    check(!ids.has(value.id) && !names.has(value.name), 'Повторяющийся ID или имя ' + value.name);
    ids.add(value.id);
    names.add(value.name);
    const provider = catalog.providers.find(item => item.provider === value.provider);
    check(provider, 'Неизвестный провайдер ' + String(value.provider));
    check(value.interval_ms === undefined || int(value.interval_ms, 250, 60000), 'Неверный интервал ' + value.name);
    check(value.events !== undefined || value.metrics !== undefined, 'Монитор без событий и метрик');
    for (const kind of ['events', 'metrics'] as const) {
      const items = value[kind];
      if (items === undefined) continue;
      check(Array.isArray(items) && items.length > 0 && items.length <= 32 && new Set(items).size === items.length &&
        items.every(item => typeof item === 'string' && own(provider[kind], item)), 'Неверный список ' + kind);
    }
    const select = value.select === undefined ? {} : value.select;
    check(object(select), 'select должен быть объектом');
    for (const [key, item] of Object.entries(select)) {
      check(own(provider.selectors, key), 'Неизвестный селектор ' + key);
      validateSelector(item, provider.selectors[key], key);
    }
    check(provider.provider !== 'fs.integrity' || own(select, 'paths'), 'Для FIM требуется select.paths');
  }
  return result as unknown as Profile;
}

function matchesPredicate(fields: Fields, { field, op, value }: Predicate, trust: Trust) {
  if (op === 'exists') return own(fields, field) === (value !== false);
  if (!own(fields, field)) return false;
  const actual = fields[field];
  if (op === 'eq') return actual === value;
  if (op === 'ne') return actual !== value;
  if (op === 'in' || op === 'not_in' || op === 'trusted' || op === 'not_trusted') {
    const list = op === 'trusted' || op === 'not_trusted'
      ? (typeof value === 'string' ? trust[value] : undefined) : value;
    return Array.isArray(list) && list.includes(actual) === (op === 'in' || op === 'trusted');
  }
  if (typeof actual !== 'number' || typeof value !== 'number') return false;
  if (op === 'gt') return actual > value;
  if (op === 'gte') return actual >= value;
  if (op === 'lt') return actual < value;
  return op === 'lte' && actual <= value;
}

export function matching(event: Event, trust = policy.trusted, rules = policy.rules) {
  if (event.quality !== 'ok') return [];
  return rules.filter(({ match }) => match.provider === event.provider &&
    (match.monitor === undefined || match.monitor === event.monitor_id) &&
    (match.event ? match.event === event.event : match.metric === event.metric) &&
    (match.where ?? []).every(predicate => matchesPredicate(event.fields, predicate, trust)));
}

export function updateIncidents(event: Event, incidents: Incident[], trust: Trust): Incident[] {
  const descriptor = catalog.providers.find(item => item.provider === event.provider);
  const identity = JSON.stringify((descriptor?.ui.identity ?? []).map(key => event.fields[key] ?? null));
  let nextId = Math.max(0, ...incidents.map(item => item.id)) + 1;
  let result = incidents;
  for (const rule of matching(event, trust)) {
    const previous = result.find(item => item.rule_id === rule.id && item.monitor_id === event.monitor_id &&
      item.identity === identity && item.status !== 'closed' && item.last_seen >= event.timestamp - rule.dedup_ms);
    const update: Incident = previous
      ? { ...previous, count: previous.count + 1, last_seen: Math.max(previous.last_seen, event.timestamp),
          first_seen: Math.min(previous.first_seen, event.timestamp) }
      : { id: nextId++, rule_id: rule.id, monitor_id: event.monitor_id, severity: rule.severity, title: rule.title,
          status: 'new', count: 1, first_seen: event.timestamp, last_seen: event.timestamp, identity, comments: [] };
    result = [update, ...result.filter(item => item.id !== update.id)];
  }
  return result;
}

export function security(incidents: Incident[], monitors: Monitor[]): Security {
  const weights = { info: 0, low: 3, medium: 8, high: 15, critical: 25 };
  const open = incidents.filter(item => item.status !== 'closed');
  const required = monitors.filter(item => item.required);
  const observed = required.filter(item => item.state === 'active').length;
  const penalties = [
    ...open.filter(item => weights[item.severity]).map(item => ({ title: item.title, points: weights[item.severity] })),
    ...required.filter(item => item.state !== 'active').map(item =>
      ({ title: item.name, points: item.state === 'ready' || item.state === 'disabled' ? 15 : 10 })),
  ];
  return {
    score: Math.max(0, 100 - penalties.reduce((sum, item) => sum + item.points, 0)),
    coverage: required.length ? Math.round(100 * observed / required.length) : 0,
    required: required.length, observed, open_incidents: open.length, penalties,
  };
}
