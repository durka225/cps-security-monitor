import { createRoot } from 'react-dom/client';
import { catalog } from './model';

createRoot(document.getElementById('root')!).render(
  <main>
    <h1>CPS Security Monitor</h1>
    <h2>Провайдеры мониторинга</h2>
    <ul>{catalog.providers.map(({ id, ui }) => <li key={id}>{ui.title}</li>)}</ul>
  </main>,
);
