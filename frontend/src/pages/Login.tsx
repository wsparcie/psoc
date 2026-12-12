import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { ApiError } from "../api";
import { useAuth } from "../auth";
import { Notice } from "../components/ui";

export default function Login() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(username, password);
      navigate("/");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "login failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth">
      <section className="auth-hero">
        <div className="brand auth-brand">
          <span className="brand-mark">S</span>
          <span className="brand-text">
            soc<span className="brand-accent">//</span>center
          </span>
        </div>
        <h1>Agentic security operations, end to end.</h1>
        <p className="muted">
          One command centre for recon, pentesting, secrets, vulnerability
          intelligence and SOC triage — for systems you own or are authorised to
          test.
        </p>
        <ul className="auth-features">
          <li>Scope-guarded scanning and live job control</li>
          <li>Finding tracking with severity, history and remediation</li>
          <li>AI-assisted triage, verification and fix proposals</li>
          <li>Wazuh / Suricata correlation with per-host risk</li>
        </ul>
        <p className="auth-foot muted">Default deny · every action audited</p>
      </section>

      <section className="auth-panel">
        <form onSubmit={submit} className="auth-form">
          <h2>Sign in</h2>
          <p className="muted small">Administrator access to this workspace.</p>
          {error && <Notice tone="error">{error}</Notice>}
          <label className="field">
            <span className="field-label">Username</span>
            <input
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              autoComplete="username"
            />
          </label>
          <label className="field">
            <span className="field-label">Password</span>
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="current-password"
            />
          </label>
          <button type="submit" className="primary block" disabled={busy}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </form>
      </section>
    </div>
  );
}
