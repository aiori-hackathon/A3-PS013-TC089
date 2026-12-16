import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { ShieldCheck } from 'lucide-react';
import { useAuth } from './contexts/AuthContext';
import LoginPage from './pages/LoginPage';
import Layout from './components/layout/Layout';
import Dashboard from './pages/Dashboard';
import Investigations from './pages/Investigations';
import InvestigationDetail from './pages/InvestigationDetail';
import EvidenceManagement from './pages/EvidenceManagement';
import LogIngestion from './pages/LogIngestion';
import Timeline from './pages/Timeline';
import IntegrityVerification from './pages/IntegrityVerification';
import IncidentAnalysis from './pages/IncidentAnalysis';
import Reports from './pages/Reports';
import TriageComparison from './pages/TriageComparison';
import LiveFeed from './pages/LiveFeed';
import AlertParameters from './pages/AlertParameters';
import Settings from './pages/Settings';

export default function App() {
  const { ready, enabled, user } = useAuth();

  if (!ready) {
    return (
      <div className="grid min-h-screen place-items-center bg-vig-bg text-vig-text-primary">
        <div className="animate-rise flex items-center gap-3">
          <span className="grid h-10 w-10 place-items-center border border-vig-accent/60 bg-vig-surface text-vig-accent shadow-[0_0_30px_-8px_rgba(200,250,107,0.35)]">
            <ShieldCheck className="h-4 w-4" />
          </span>
          <div>
            <div className="font-serif text-xl leading-none">Vigilance</div>
            <div className="mt-1 flex items-center gap-2 text-[11px] text-vig-text-muted">
              <span className="pulse-dot h-1 w-1 rounded-full bg-vig-accent" />
              Opening workspace…
            </div>
          </div>
        </div>
      </div>
    );
  }

  if (enabled && !user) {
    return <LoginPage />;
  }

  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Layout />}>
          <Route index element={<Dashboard />} />
          <Route path="investigations" element={<Investigations />} />
          <Route path="investigations/:id" element={<InvestigationDetail />} />
          <Route path="evidence" element={<EvidenceManagement />} />
          <Route path="ingestion" element={<LogIngestion />} />
          <Route path="live" element={<LiveFeed />} />
          <Route path="timeline" element={<Timeline />} />
          <Route path="integrity" element={<IntegrityVerification />} />
          <Route path="analysis" element={<IncidentAnalysis />} />
          <Route path="alert-parameters" element={<AlertParameters />} />
          <Route path="reports" element={<Reports />} />
          <Route path="triage" element={<TriageComparison />} />
          <Route path="settings" element={<Settings />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
