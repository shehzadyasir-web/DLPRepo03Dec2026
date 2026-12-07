import { Navigate, Route, Routes } from "react-router-dom";
import { useEffect, useState } from "react";
import Shell from "./components/Shell";
import LoginPage from "./pages/Login";
import OverviewPage from "./pages/Overview";
import IncidentsPage from "./pages/Incidents";
import CompliancePage from "./pages/Compliance";
import MediaSanitizationPage from "./pages/MediaSanitization";
import PolicyPage from "./pages/Policy";
import AgentsPage from "./pages/Agents";
import AuditPage from "./pages/Audit";
import UsersPage from "./pages/Users";
import ReportsPage from "./pages/Reports";
import HealthPage from "./pages/Health";
import SiemIntegrationsPage from "./pages/SiemIntegrations";
import DetectionPage from "./pages/Detection";
import ConnectorsPage from "./pages/Connectors";
import SearchPage from "./pages/Search";
import { Me, api, getToken } from "./api";
import { OverviewRangeProvider } from "./lib/overviewRange";

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(!!getToken());

  useEffect(() => {
    const t = getToken();
    if (!t) return;
    api<Me>("/api/me")
      .then(setMe)
      .catch(() => setMe(null))
      .finally(() => setLoading(false));
  }, []);

  if (!getToken()) {
    return <LoginPage onLogin={setMe} />;
  }
  if (loading) return <p className="muted" style={{ padding: "2rem" }}>Loading console…</p>;
  if (!me) return <LoginPage onLogin={setMe} />;

  return (
    <OverviewRangeProvider>
      <Shell me={me}>
        <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/search" element={<SearchPage />} />
        <Route path="/compliance" element={<CompliancePage />} />
        <Route path="/media-sanitization" element={<MediaSanitizationPage me={me} />} />
        <Route path="/policy" element={<PolicyPage me={me} />} />
        <Route path="/detection" element={<DetectionPage me={me} />} />
        <Route path="/connectors" element={<ConnectorsPage me={me} />} />
        <Route path="/agents" element={<AgentsPage />} />
        <Route path="/audit" element={<AuditPage />} />
        <Route path="/users" element={<UsersPage />} />
        <Route path="/reports" element={<ReportsPage me={me} />} />
        <Route path="/health" element={<HealthPage me={me} />} />
        <Route path="/siem" element={<SiemIntegrationsPage me={me} />} />
        <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Shell>
    </OverviewRangeProvider>
  );
}