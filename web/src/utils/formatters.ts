import type { Severity } from '../types/security';

export function formatTimestampNs(ns: number): string {
  if (!ns || ns <= 0) return '—';
  const date = new Date(Math.floor(ns / 1_000_000));
  return date.toLocaleTimeString('ru-RU', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatUptime(seconds: number): string {
  const hrs = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  if (hrs > 0) return `${hrs}ч ${mins}м`;
  if (mins > 0) return `${mins}м ${secs}с`;
  return `${secs}с`;
}

export function formatMemoryKb(kb: number): string {
  if (kb >= 1024) return `${(kb / 1024).toFixed(1)} МБ`;
  return `${kb} КБ`;
}

const SEVERITY_LABELS: Record<Severity, string> = {
  info: 'ИНФО',
  low: 'НИЗКИЙ',
  medium: 'СРЕДНИЙ',
  high: 'ВЫСОКИЙ',
  critical: 'КРИТИЧ.',
};

export function severityLabel(sev: Severity): string {
  return SEVERITY_LABELS[sev] ?? sev;
}

const EVENT_TYPE_LABELS: Record<string, string> = {
  proc_exec: 'Запуск процесса',
  proc_exit: 'Завершение процесса',
  usb_add: 'Подключение USB',
  usb_remove: 'Отключение USB',
  net_register: 'Новый сетевой интерфейс',
  net_unregister: 'Удаление сетевого интерфейса',
  net_up: 'Интерфейс поднят',
  net_down: 'Интерфейс остановлен',
  bus_add: 'Новое устройство на шине',
  bus_remove: 'Удаление устройства с шины',
  module_load: 'Загрузка модуля ядра',
  module_unload: 'Выгрузка модуля ядра',
  kernel_integrity: 'Целостность ядра',
};

export function eventTypeLabel(typeName: string): string {
  return EVENT_TYPE_LABELS[typeName] ?? typeName;
}
