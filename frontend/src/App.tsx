import type { ReactNode } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./auth";
import Layout from "./components/Layout";
import Dashboard from "./pages/Dashboard";
import Automation from "./pages/Automation";
import Audit from "./pages/Audit";
import Users from "./pages/Users";
import FindingDetail from "./pages/FindingDetail";
import Findings from "./pages/Findings";
import Intel from "./pages/Intel";
import JobDetail from "./pages/JobDetail";
import Lab from "./pages/Lab";
import Login from "./pages/Login";
import Recon from "./pages/Recon";
import Reports from "./pages/Reports";
import Scope from "./pages/Scope";
import Soc from "./pages/Soc";
import Threat from "./pages/Threat";
import NetworkMap from "./pages/NetworkMap";

function Protected({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) {
    return <div className="boot">Loading…</div>;
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        element={
          <Protected>
            <Layout />
          </Protected>
        }
      >
        <Route index element={<Dashboard />} />
        <Route path="findings" element={<Findings />} />
        <Route path="findings/:id" element={<FindingDetail />} />
        <Route path="scope" element={<Scope />} />
        <Route path="recon" element={<Recon />} />
        <Route path="automation" element={<Automation />} />
        <Route path="recon/jobs/:id" element={<JobDetail />} />
        <Route path="intel" element={<Intel />} />
        <Route path="soc" element={<Soc />} />
        <Route path="threat" element={<Threat />} />
        <Route path="map" element={<NetworkMap />} />
        <Route path="lab" element={<Lab />} />
        <Route path="reports" element={<Reports />} />
        <Route path="users" element={<Users />} />
        <Route path="audit" element={<Audit />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <AppRoutes />
    </AuthProvider>
  );
}
