import type {
  DeviceInfo,
  ProcessInfo,
  SecureBootStatus,
  SecurityAlert,
  SecurityEvent,
  Severity,
  SystemOverview,
} from '../types/security';

const nowNs = () => Date.now() * 1_000_000;

export type SimIncidentKind = 'usb' | 'tmp_exec' | 'suid' | 'kmod';

const INITIAL_PROCESSES: ProcessInfo[] = [
  { pid: 1, ppid: 0, uid: 0, name: 'systemd', state: 'S', exe_path: '/usr/lib/systemd/systemd', cmdline: '/sbin/init splash', rss_kb: 14820 },
  { pid: 412, ppid: 1, uid: 0, name: 'systemd-journal', state: 'S', exe_path: '/usr/lib/systemd/systemd-journald', cmdline: '/usr/lib/systemd/systemd-journald', rss_kb: 19240 },
  { pid: 451, ppid: 1, uid: 0, name: 'systemd-udevd', state: 'S', exe_path: '/usr/lib/systemd/systemd-udevd', cmdline: '/usr/lib/systemd/systemd-udevd', rss_kb: 9410 },
  { pid: 780, ppid: 1, uid: 0, name: 'NetworkManager', state: 'S', exe_path: '/usr/sbin/NetworkManager', cmdline: '/usr/sbin/NetworkManager --no-daemon', rss_kb: 21450 },
  { pid: 842, ppid: 1, uid: 0, name: 'sshd', state: 'S', exe_path: '/usr/sbin/sshd', cmdline: 'sshd: /usr/sbin/sshd -D [listener]', rss_kb: 8640 },
  { pid: 915, ppid: 1, uid: 1000, name: 'wayfire', state: 'S', exe_path: '/usr/bin/wayfire', cmdline: '/usr/bin/wayfire', rss_kb: 68120 },
  { pid: 1120, ppid: 1, uid: 0, name: 'cps-secmon-daem', state: 'S', exe_path: '/opt/cps-secmon/cps-secmon-daemon', cmdline: '/opt/cps-secmon/cps-secmon-daemon --host 0.0.0.0 --port 8080 --device /dev/cps_secmon', rss_kb: 12360 },
  { pid: 1408, ppid: 842, uid: 1000, name: 'bash', state: 'S', exe_path: '/usr/bin/bash', cmdline: '-bash', rss_kb: 5210 },
  { pid: 1522, ppid: 1, uid: 0, name: 'cron', state: 'S', exe_path: '/usr/sbin/cron', cmdline: '/usr/sbin/cron -f', rss_kb: 3840 },
  { pid: 1689, ppid: 1, uid: 105, name: 'avahi-daemon', state: 'S', exe_path: '/usr/sbin/avahi-daemon', cmdline: 'avahi-daemon: running [raspberrypi.local]', rss_kb: 4120 },
];

const INITIAL_DEVICES: DeviceInfo[] = [
  { bus: 'usb', id: 'usb1', name: 'xHCI Host Controller', driver: 'usbcore', status: 'connected', details: 'vid=1d6b pid=0002 speed=480Mbps' },
  { bus: 'usb', id: 'usb2', name: 'xHCI Host Controller', driver: 'usbcore', status: 'connected', details: 'vid=1d6b pid=0003 speed=5000Mbps' },
  { bus: 'usb', id: '4-1', name: 'USB HUB', driver: 'usbcore', status: 'connected', details: 'vid=2109 pid=3431 speed=480Mbps' },
  { bus: 'usb', id: '4-1.4', name: 'USB PnP Audio Device', driver: 'usbcore', status: 'connected', details: 'vid=0d8c pid=013c speed=12Mbps' },
  { bus: 'net', id: 'eth0', name: 'eth0', driver: 'macb', status: 'up', details: 'mac=2c:cf:67:4a:18:91' },
  { bus: 'net', id: 'wlan0', name: 'wlan0', driver: 'brcmfmac', status: 'down', details: 'mac=2c:cf:67:4a:18:92' },
  { bus: 'net', id: 'lo', name: 'lo', driver: 'virtual', status: 'unknown', details: 'mac=00:00:00:00:00:00' },
  { bus: 'pci', id: '0002:00:00.0', name: 'PCI 0x14e4:0x2712', driver: 'pcieport', status: 'bound', details: 'slot=0002:00:00.0' },
  { bus: 'pci', id: '0002:01:00.0', name: 'PCI 0x1de4:0x0001', driver: 'rp1', status: 'bound', details: 'slot=0002:01:00.0' },
  { bus: 'i2c', id: 'i2c-13', name: 'i2c-13', driver: 'none', status: 'present', details: 'bus=i2c' },
  { bus: 'i2c', id: 'i2c-14', name: 'i2c-14', driver: 'none', status: 'present', details: 'bus=i2c' },
  { bus: 'spi', id: 'spi10.0', name: 'spi10.0', driver: 'spidev', status: 'present', details: 'spi:spidev' },
];

class DemoSimulator {
  private startedAt = Date.now() - 540_000;
  private seq = 1;
  private alertId = 1;
  private usbAttached = false;
  private tickCount = 0;

  private processes: ProcessInfo[] = [...INITIAL_PROCESSES];
  private devices: DeviceInfo[] = [...INITIAL_DEVICES];
  private events: SecurityEvent[] = [];
  private alerts: SecurityAlert[] = [];
  private listeners = new Set<() => void>();
  private timerId: number | null = null;

  constructor() {
    this.seedInitialState();
  }

  private seedInitialState() {
    const base = nowNs() - 90_000_000_000;
    this.pushEvent({
      timestamp_ns: base,
      type: 13,
      type_name: 'kernel_integrity',
      severity: 'info',
      pid: 0, ppid: 0, uid: 0, euid: 0, flags: 0x1000,
      comm: '', subsystem: 'kernel', detail: 'init_ok mod_taints=0x1000',
    });
    this.pushEvent({
      timestamp_ns: base + 5_000_000_000,
      type: 11,
      type_name: 'module_load',
      severity: 'high',
      pid: 0, ppid: 0, uid: 0, euid: 0, flags: 0x1000,
      comm: '', subsystem: 'kernel', detail: 'module=cps_secmon mod_taints=0x1000',
    });
    this.pushAlert({
      event_seq_id: 0,
      timestamp_ns: base + 6_000_000_000,
      severity: 'low',
      rule_id: 'BOOT-002',
      title: 'Kernel Lockdown отключён',
      description: 'Текущий режим lockdown: unavailable',
      subsystem: 'boot',
    });
    this.pushEvent({
      timestamp_ns: base + 20_000_000_000,
      type: 1,
      type_name: 'proc_exec',
      severity: 'info',
      pid: 1408, ppid: 842, uid: 1000, euid: 1000, flags: 0,
      comm: 'bash', subsystem: 'proc', detail: '/usr/bin/bash',
    });
    this.simulateIncident('suid', base + 35_000_000_000);
  }

  private pushEvent(partial: Omit<SecurityEvent, 'seq_id'>): SecurityEvent {
    const evt: SecurityEvent = { ...partial, seq_id: this.seq++ };
    this.events.unshift(evt);
    if (this.events.length > 250) this.events.pop();
    return evt;
  }

  private pushAlert(partial: Omit<SecurityAlert, 'id' | 'acknowledged'>): SecurityAlert {
    const alert: SecurityAlert = { ...partial, id: this.alertId++, acknowledged: false };
    this.alerts.unshift(alert);
    if (this.alerts.length > 200) this.alerts.pop();
    return alert;
  }

  private notify() {
    for (const fn of this.listeners) fn();
  }

  private ensureTimer() {
    if (this.timerId !== null) return;
    this.timerId = window.setInterval(() => this.runScheduledTick(), 4500);
  }

  private runScheduledTick() {
    this.tickCount++;
    const ts = nowNs();

    if (this.tickCount % 5 === 0) {
      this.simulateIncident(this.usbAttached ? 'tmp_exec' : 'usb', ts);
      return;
    }

    const sampleBins = [
      { comm: 'systemd-udevd', path: '/usr/lib/systemd/systemd-udevd', uid: 0 },
      { comm: 'ps', path: '/usr/bin/ps', uid: 1000 },
      { comm: 'ip', path: '/usr/sbin/ip', uid: 0 },
      { comm: 'journalctl', path: '/usr/bin/journalctl', uid: 0 },
      { comm: 'vcgencmd', path: '/usr/bin/vcgencmd', uid: 1000 },
    ];
    const item = sampleBins[this.tickCount % sampleBins.length];
    const pid = 2000 + (this.tickCount % 400);

    this.pushEvent({
      timestamp_ns: ts,
      type: 1,
      type_name: 'proc_exec',
      severity: 'info',
      pid, ppid: 1408, uid: item.uid, euid: item.uid, flags: 0,
      comm: item.comm, subsystem: 'proc', detail: item.path,
    });
    this.notify();
  }

  public simulateIncident(kind: SimIncidentKind, customTs?: number) {
    const ts = customTs ?? nowNs();

    if (kind === 'usb') {
      if (!this.usbAttached) {
        this.usbAttached = true;
        const evt = this.pushEvent({
          timestamp_ns: ts,
          type: 3,
          type_name: 'usb_add',
          severity: 'high',
          pid: 0, ppid: 0, uid: 0, euid: 0, flags: 0,
          comm: '', subsystem: 'usb',
          detail: 'vid=8564 pid=1000 bus=4 path=1.2 prod=Mass Storage Device',
        });
        this.pushAlert({
          event_seq_id: evt.seq_id,
          timestamp_ns: ts,
          severity: 'high',
          rule_id: 'DEV-001',
          title: 'Подключено новое USB-устройство',
          description: evt.detail,
          subsystem: 'usb',
        });
        this.devices = [
          {
            bus: 'usb', id: '4-1.2', name: 'Mass Storage Device',
            driver: 'usb-storage', status: 'connected',
            details: 'vid=8564 pid=1000 mfg=JetFlash speed=480Mbps',
          },
          ...this.devices.filter((d) => d.id !== '4-1.2'),
        ];
      } else {
        this.usbAttached = false;
        this.pushEvent({
          timestamp_ns: ts,
          type: 4,
          type_name: 'usb_remove',
          severity: 'low',
          pid: 0, ppid: 0, uid: 0, euid: 0, flags: 0,
          comm: '', subsystem: 'usb',
          detail: 'vid=8564 pid=1000 bus=4 path=1.2 prod=Mass Storage Device',
        });
        this.devices = this.devices.filter((d) => d.id !== '4-1.2');
      }
    } else if (kind === 'tmp_exec') {
      const pid = 3100 + (this.seq % 200);
      const evt = this.pushEvent({
        timestamp_ns: ts,
        type: 1,
        type_name: 'proc_exec',
        severity: 'high',
        pid, ppid: 1408, uid: 1000, euid: 1000, flags: 0,
        comm: 'payload_test', subsystem: 'proc', detail: '/tmp/payload_test',
      });
      this.pushAlert({
        event_seq_id: evt.seq_id,
        timestamp_ns: ts,
        severity: 'high',
        rule_id: 'PROC-001',
        title: 'Запуск бинарного файла из временного каталога',
        description: `Процесс payload_test (PID ${pid}) запущен из /tmp/payload_test`,
        subsystem: 'proc',
      });
    } else if (kind === 'suid') {
      const pid = 2800 + (this.seq % 200);
      const evt = this.pushEvent({
        timestamp_ns: ts,
        type: 1,
        type_name: 'proc_exec',
        severity: 'critical',
        pid, ppid: 1408, uid: 1000, euid: 0, flags: 0,
        comm: 'sudo', subsystem: 'proc', detail: '/usr/bin/sudo',
      });
      this.pushAlert({
        event_seq_id: evt.seq_id,
        timestamp_ns: ts,
        severity: 'critical',
        rule_id: 'PROC-002',
        title: 'Выполнение процесса с повышением привилегий (SUID root)',
        description: 'Пользователь UID=1000 запустил /usr/bin/sudo с EUID=0',
        subsystem: 'proc',
      });
    } else if (kind === 'kmod') {
      const evt = this.pushEvent({
        timestamp_ns: ts,
        type: 11,
        type_name: 'module_load',
        severity: 'high',
        pid: 0, ppid: 0, uid: 0, euid: 0, flags: 0,
        comm: '', subsystem: 'kernel', detail: 'module=exfat mod_taints=0x0',
      });
      this.pushAlert({
        event_seq_id: evt.seq_id,
        timestamp_ns: ts,
        severity: 'high',
        rule_id: 'KRN-001',
        title: 'Загружен модуль ядра Linux',
        description: evt.detail,
        subsystem: 'kernel',
      });
    }

    this.notify();
  }

  public getOverview(): SystemOverview {
    const active = this.alerts.filter((a) => !a.acknowledged);
    const highCrit = active.filter(
      (a) => a.severity === 'high' || a.severity === 'critical'
    );
    return {
      host: {
        hostname: 'raspberrypi',
        kernel_release: '6.12.75+rpt-rpi-2712',
        architecture: 'aarch64',
        uptime_sec: Math.floor((Date.now() - this.startedAt) / 1000),
        load_1m: 0.18,
        load_5m: 0.14,
        load_15m: 0.11,
      },
      kernel_device_connected: true,
      secure_boot_enabled: true,
      total_events: this.seq - 1,
      total_alerts: this.alerts.length,
      active_alerts: active.length,
      high_critical_alerts: highCrit.length,
      process_count: this.processes.length,
      device_count: this.devices.length,
      last_event_ns: this.events[0]?.timestamp_ns ?? nowNs(),
    };
  }

  public getSecureBoot(): SecureBootStatus {
    return {
      platform_model: 'Raspberry Pi Compute Module 5 Rev 1.0',
      boot_mode: 'Raspberry Pi EEPROM / Device Tree',
      lockdown_mode: 'unavailable',
      secure_boot_enabled: true,
      module_sig_enforced: false,
      kernel_module_loaded: true,
      kernel_taint_mask: 0x1000,
      checked_at_ns: nowNs(),
      checks: [
        { key: 'secure_boot', label: 'Secure Boot / Подпись загрузчика', value: 'Включён', status: 'ok', note: 'Raspberry Pi EEPROM / Device Tree' },
        { key: 'kernel_lockdown', label: 'Kernel Lockdown LSM', value: 'unavailable', status: 'warn', note: 'Режим lockdown не включён' },
        { key: 'module_sig', label: 'Проверка подписей модулей (sig_enforce)', value: 'Отключена', status: 'warn', note: 'Разрешена загрузка неподписанных .ko' },
        { key: 'kernel_taint', label: 'Целостность ядра (kernel.tainted)', value: '0x1000', status: 'warn', note: 'Установлены флаги taint (например, out-of-tree модуль)' },
        { key: 'cps_sensor', label: 'Модуль ядра cps_secmon.ko', value: 'Активен (/dev/cps_secmon)', status: 'ok', note: 'Сбор событий из ядра работает' },
      ],
    };
  }

  public getProcesses(): ProcessInfo[] {
    return [...this.processes];
  }

  public getDevices(): DeviceInfo[] {
    return [...this.devices];
  }

  public getEvents(limit = 200, subsystem = ''): SecurityEvent[] {
    const src = subsystem
      ? this.events.filter((e) => e.subsystem === subsystem)
      : this.events;
    return src.slice(0, limit);
  }

  public getAlerts(limit = 200): SecurityAlert[] {
    return this.alerts.slice(0, limit);
  }

  public acknowledgeAlert(id: number): { acknowledged: boolean } {
    const found = this.alerts.find((a) => a.id === id);
    if (!found) return { acknowledged: false };
    found.acknowledged = true;
    this.notify();
    return { acknowledged: true };
  }

  public subscribe(onUpdate: () => void): () => void {
    this.listeners.add(onUpdate);
    this.ensureTimer();
    window.setTimeout(onUpdate, 150);
    return () => {
      this.listeners.delete(onUpdate);
    };
  }
}

const sim = new DemoSimulator();

export const demoSecurityApi = {
  getOverview: async () => sim.getOverview(),
  getSecureBoot: async () => sim.getSecureBoot(),
  getProcesses: async () => sim.getProcesses(),
  getDevices: async () => sim.getDevices(),
  getEvents: async (limit = 200, subsystem = '') => sim.getEvents(limit, subsystem),
  getAlerts: async (limit = 200) => sim.getAlerts(limit),
  acknowledgeAlert: async (id: number) => sim.acknowledgeAlert(id),
  triggerScan: async () => {
    sim.simulateIncident('kmod');
    return { status: 'rescanned' };
  },
  subscribeStream: (onUpdate: () => void, _onError: () => void) =>
    sim.subscribe(onUpdate),
};

export function triggerDemoIncident(kind: SimIncidentKind) {
  sim.simulateIncident(kind);
}

export type { Severity };
