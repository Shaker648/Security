import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';

import App from './App';
import { AuthProvider } from './app/AuthContext';
import { ItineraryProvider } from './app/ItineraryContext';
import { API_BASE } from './api/client';
import './styles.css';

// The mock backend is opt-out rather than opt-in so the project runs with a
// bare `npm run dev`. Setting VITE_USE_MOCK=false points the same client at
// the real service the backend role is building.
if (import.meta.env.DEV && import.meta.env.VITE_USE_MOCK !== 'false') {
  const { installMockBackend } = await import('./mock/server');
  installMockBackend(API_BASE);
}

const container = document.getElementById('root');
if (!container) throw new Error('#root missing from index.html');

createRoot(container).render(
  <StrictMode>
    <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <AuthProvider>
        <ItineraryProvider>
          <App />
        </ItineraryProvider>
      </AuthProvider>
    </BrowserRouter>
  </StrictMode>,
);
