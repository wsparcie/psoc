import type { ReactNode } from "react";
import { Link, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { AuthProvider, useAuth } from "./auth";
import Dashboard from "./pages/Dashboard";
import FindingDetail from "./pages/FindingDetail";
import Findings from "./pages/Findings";
import Login from "./pages/Login";
import Scope from "./pages/Scope";

function Layout({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const onLogout = async () => {
    await logout();
    navigate("/login");
  };

  return (
    <div className="app">
      <header>
        <strong>soc-center</strong>
        <nav>
          <Link to="/">Dashboard</Link>
          <Link to="/findings">Findings</Link>
          <Link to="/scope">Scope</Link>
        </nav>
        <span className="user">
          {user} <button onClick={onLogout}>Log out</button>
        </span>
      </header>
      <main>{children}</main>
    </div>
  );
}

function Protected({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) {
    return <p className="muted">Loading…</p>;
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return <Layout>{children}</Layout>;
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        path="/"
        element={
          <Protected>
            <Dashboard />
          </Protected>
        }
      />
      <Route
        path="/findings"
        element={
          <Protected>
            <Findings />
          </Protected>
        }
      />
      <Route
        path="/findings/:id"
        element={
          <Protected>
            <FindingDetail />
          </Protected>
        }
      />
      <Route
        path="/scope"
        element={
          <Protected>
            <Scope />
          </Protected>
        }
      />
      <Route path="*" element={<Navigate to="/" replace />} />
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
