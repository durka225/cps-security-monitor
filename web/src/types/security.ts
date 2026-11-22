export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface HostInfo {
  hostname: string;
  kernel_release: string;
  architecture: string;
  uptime_sec: number;
  load_1m: number;
  load_5m: number;
  load_15m: number;
}

export interface SystemOverview {
  host: HostInfo;
  kernel_device_connected: boolean;
  secure_boot_enabled: boolean;
  total_events: number;
  total_alerts: number;
  active_alerts: number;
  high_critical_alerts: number;
  process_count: number;
  device_count: number;
  last_event_ns: number;
}

export interface SecureBootCheck {
  key: string;
  label: string;
  value: string;
  status: 'ok' | 'warn' | 'fail' | 'unknown';
  note: string;
}

export interface SecureBootStatus {
  platform_model: string;
  boot_mode: string;
  lockdown_mode: string;
  secure_boot_enabled: boolean;
  module_sig_enforced: boolean;
  kernel_module_loaded: boolean;
  kernel_taint_mask: number;
  checked_at_ns: number;
  checks: SecureBootCheck[];
}

export interface ProcessInfo {
  pid: number;
  ppid: number;
  uid: number;
  name: string;
  state: string;
  exe_path: string;
  cmdline: string;
  rss_kb: number;
}

export interface DeviceInfo {
  bus: string;
  id: string;
  name: string;
  driver: string;
  status: string;
  details: string;
}

export interface SecurityEvent {
  seq_id: number;
  timestamp_ns: number;
  type: number;
  type_name: string;
  severity: Severity;
  pid: number;
  ppid: number;
  uid: number;
  euid: number;
  flags: number;
  comm: string;
  subsystem: string;
  detail: string;
}

export interface SecurityAlert {
  id: number;
  event_seq_id: number;
  timestamp_ns: number;
  severity: Severity;
  rule_id: string;
  title: string;
  description: string;
  subsystem: string;
  acknowledged: boolean;
}

export type SectionId =
  | 'overview'
  | 'secure-boot'
  | 'processes'
  | 'devices'
  | 'events'
  | 'alerts';
