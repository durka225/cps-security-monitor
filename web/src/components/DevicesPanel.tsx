import { useMemo, useState } from 'react';
import type { DeviceInfo } from '../types/security';

interface DevicesPanelProps {
  devices: DeviceInfo[];
}

const BUSES = ['', 'usb', 'net', 'pci', 'i2c', 'spi'];

export function DevicesPanel({ devices }: DevicesPanelProps) {
  const [bus, setBus] = useState('');

  const filtered = useMemo(
    () => (bus ? devices.filter((d) => d.bus === bus) : devices),
    [devices, bus]
  );

  return (
    <div>
      <div className="page-header">
        <h1>Подключённые устройства и интерфейсы</h1>
        <span className="page-note">
          USB, сетевые интерфейсы, PCIe, I2C, SPI (/sys)
        </span>
      </div>

      <section className="section-block">
        <div className="section-head">
          <h2>Реестр устройств ({filtered.length})</h2>
          <div className="toolbar">
            <select
              className="select"
              value={bus}
              onChange={(e) => setBus(e.target.value)}
            >
              {BUSES.map((b) => (
                <option key={b || 'all'} value={b}>
                  {b ? `Шина: ${b.toUpperCase()}` : 'Все интерфейсы'}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Шина</th>
                <th>ID</th>
                <th>Устройство</th>
                <th>Драйвер</th>
                <th>Статус</th>
                <th>Параметры</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="empty-cell">
                    Устройства для выбранного интерфейса не обнаружены
                  </td>
                </tr>
              ) : (
                filtered.map((d) => (
                  <tr key={`${d.bus}:${d.id}`}>
                    <td>
                      <span className="tag">{d.bus.toUpperCase()}</span>
                    </td>
                    <td className="mono">{d.id}</td>
                    <td>{d.name}</td>
                    <td className="mono">{d.driver}</td>
                    <td className="mono">{d.status}</td>
                    <td className="mono">{d.details}</td>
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
