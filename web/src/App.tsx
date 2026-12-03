import { useState } from 'react';
import { AlertsPanel } from './components/AlertsPanel';
import { DevicesPanel } from './components/DevicesPanel';
import { EventsPanel } from './components/EventsPanel';
import { OverviewPanel } from './components/OverviewPanel';
import { ProcessesPanel } from './components/ProcessesPanel';
import { SecureBootPanel } from './components/SecureBootPanel';
import { Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { useSecurityData } from './hooks/useSecurityData';
import type { SectionId } from './types/security';

export function App() {
  const [section, setSection] = useState<SectionId>('overview');
  const data = useSecurityData();

  return (
    <div className="app-shell">
      <Sidebar active={section} onSelect={setSection} overview={data.overview} />

      <div className="main-area">
        <TopBar
          overview={data.overview}
          streamConnected={data.streamConnected}
          onScan={() => void data.triggerScan()}
        />

        <main className="content">
          {data.error && (
            <div className="error-banner">
              Нет связи с userspace-демоном: {data.error}
            </div>
          )}

          {section === 'overview' && (
            <OverviewPanel
              overview={data.overview}
              secureBoot={data.secureBoot}
              events={data.events}
              alerts={data.alerts}
              onAckAlert={(id) => void data.acknowledgeAlert(id)}
            />
          )}

          {section === 'secure-boot' && (
            <SecureBootPanel secureBoot={data.secureBoot} />
          )}

          {section === 'processes' && (
            <ProcessesPanel processes={data.processes} />
          )}

          {section === 'devices' && <DevicesPanel devices={data.devices} />}

          {section === 'events' && <EventsPanel events={data.events} />}

          {section === 'alerts' && (
            <AlertsPanel
              alerts={data.alerts}
              onAckAlert={(id) => void data.acknowledgeAlert(id)}
            />
          )}
        </main>
      </div>
    </div>
  );
}
