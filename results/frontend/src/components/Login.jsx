import { useState } from "react";
import { login, storeSession } from "../api.js";

// Login screen. On success the token + user are stored in localStorage and
// the parent (App) is told to show the dashboard.
export default function Login({ onLogin }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      const data = await login(username.trim(), password);
      storeSession(data.token, data.user);
      onLogin(data.user);
    } catch (err) {
      setError(
        err.status === 401
          ? "Incorrect username or password. Please try again."
          : err.message
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-shield" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="44" height="44" fill="none">
            <path
              d="M12 2l8 3v6c0 5-3.5 9.3-8 11-4.5-1.7-8-6-8-11V5l8-3z"
              stroke="currentColor"
              strokeWidth="1.8"
              fill="rgba(255,255,255,0.12)"
            />
            <path
              d="M8.5 12l2.5 2.5 4.5-5"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
        </div>
        <h1>AI-Based Real-Time Cyber Threat Detection System</h1>
        <p className="login-subtitle">
          Using Machine Learning — Final Year Project, BS Computer Science, GCUF
        </p>

        <form onSubmit={handleSubmit} className="login-form">
          <label htmlFor="username">Username</label>
          <input
            id="username"
            type="text"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            required
          />
          <label htmlFor="password">Password</label>
          <input
            id="password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
          />
          {error && <div className="alert-box error">{error}</div>}
          <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
            {busy ? "Signing in…" : "Sign In"}
          </button>
        </form>

        <div className="demo-hint">
          Demo account — username: <strong>admin</strong> &nbsp;|&nbsp; password:{" "}
          <strong>admin123</strong>
        </div>
      </div>
    </div>
  );
}
