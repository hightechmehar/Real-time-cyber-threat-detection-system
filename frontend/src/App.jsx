import { useCallback, useEffect, useRef, useState } from "react";
import {
  clearSession,
  fetchAlerts,
  fetchHistory,
  fetchModel,
  fetchStatistics,
  fetchStatus,
  getStoredUser,
  getToken,
  startMonitoring,
  stopMonitoring,
  updateAlertStatus,
} from "./api.js";
import Login from "./components/Login.jsx";
import Charts from "./components/Charts.jsx";
import AlertsTable from "./components/AlertsTable.jsx";
import HistoryTable from "./components/HistoryTable.jsx";
import ModelPanel from "./components/ModelPanel.jsx";
import { formatNumber, formatTime, formatUptime } from "./utils.js";

// How often the dashboard refreshes itself from the backend (milliseconds).
const POLL_INTERVAL_MS = 3000;

export default function App() {
  // --- session state -------------------------------------------------------
  const [user, setUser] = useState(() => (getToken() ? getStoredUser() : null));

  // --- dashboard data ------------------------------------------------------
  const [status, setStatus] = useState(null);
  const [statistics, setStatistics] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [history, setHistory] = useState([]);
  const [model, setModel] = useState(null);

  // --- UI state ------------------------------------------------------------
  const [mode, setMode] = useState("demo");
  const [statusFilter, setStatusFilter] = useState("");
  const [loading, setLoading] = useState(false);
  const [offlineError, setOfflineError] = useState("");
  const [actionError, setActionError] = useState("");
  const [actionBusy, setActionBusy] = useState(false);
  const [updatingId, setUpdatingId] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);

  // Keep the latest filter in a ref so the polling interval always uses it.
  const filterRef = useRef(statusFilter);
  filterRef.current = statusFilter;

  const handleLogout = useCallback(() => {
    clearSession();
    setUser(null);
    setStatus(null);
    setStatistics(null);
    setAlerts([]);
    setHistory([]);
    setModel(null);
  }, []);

  // Load everything the dashboard needs in parallel. Individual failures are
  // tolerated (that panel keeps its old data); if every request fails we show
  // the "backend offline" banner.
  const refresh = useCallback(async () => {
    const results = await Promise.allSettled([
      fetchStatus(),
      fetchStatistics(),
      fetchAlerts(50, filterRef.current),
      fetchHistory(100),
      fetchModel(),
    ]);
    const [statusRes, statsRes, alertsRes, historyRes, modelRes] = results;

    if (results.some((r) => r.status === "rejected" && r.reason?.status === 401)) {
      handleLogout();
      return;
    }
    if (statusRes.status === "fulfilled") setStatus(statusRes.value);
    if (statsRes.status === "fulfilled") setStatistics(statsRes.value);
    if (alertsRes.status === "fulfilled") setAlerts(alertsRes.value.alerts || []);
    if (historyRes.status === "fulfilled") setHistory(historyRes.value.events || []);
    if (modelRes.status === "fulfilled") setModel(modelRes.value);

    if (results.every((r) => r.status === "rejected")) {
      setOfflineError(
        "Backend is offline. Start the Flask backend first (in the backend folder run: python app.py), then this dashboard will connect automatically."
      );
    } else {
      setOfflineError("");
      setLastUpdated(new Date());
    }
  }, [handleLogout]);

  // Initial load + auto-refresh polling every 3 seconds while logged in.
  useEffect(() => {
    if (!user) return undefined;
    setLoading(true);
    refresh().finally(() => setLoading(false));
    const timer = setInterval(refresh, POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [user, refresh]);

  // Re-fetch alerts immediately when the status filter changes.
  useEffect(() => {
    if (user) refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [statusFilter]);

  async function handleStart() {
    setActionError("");
    setActionBusy(true);
    try {
      await startMonitoring(mode);
      await refresh();
    } catch (err) {
      setActionError(
        mode === "live"
          ? `Live monitoring could not be started: ${err.message} ` +
              "Live capture needs packet-capture permissions (run the backend as Administrator / with sudo) and a valid network interface. You can use Demo mode instead."
          : `Monitoring could not be started: ${err.message}`
      );
    } finally {
      setActionBusy(false);
    }
  }

  async function handleStop() {
    setActionError("");
    setActionBusy(true);
    try {
      await stopMonitoring();
      await refresh();
    } catch (err) {
      setActionError(`Monitoring could not be stopped: ${err.message}`);
    } finally {
      setActionBusy(false);
    }
  }

  async function handleUpdateAlert(id, newStatus) {
    setUpdatingId(id);
    setActionError("");
    try {
      await updateAlertStatus(id, newStatus);
      await refresh();
    } catch (err) {
      setActionError(`Alert could not be updated: ${err.message}`);
    } finally {
      setUpdatingId(null);
    }
  }

  if (!user) {
    return <Login onLogin={setUser} />;
  }

  const monitoring = Boolean(status?.monitoring);
  const statCards = [
    { label: "Total Events", value: statistics?.total_events, color: "blue" },
    { label: "Total Alerts", value: statistics?.total_alerts, color: "red" },
    { label: "Normal", value: statistics?.normal_count, color: "green" },
    { label: "Suspicious", value: statistics?.suspicious_count, color: "yellow" },
    { label: "Malicious", value: statistics?.malicious_count, color: "orange" },
  ];

  return (
    <div className="layout">
      {/* ---------------- Sidebar ---------------- */}
      <aside className="sidebar">
        <div className="brand">
          <svg viewBox="0 0 24 24" width="34" height="34" fill="none" aria-hidden="true">
            <path
              d="M12 2l8 3v6c0 5-3.5 9.3-8 11-4.5-1.7-8-6-8-11V5l8-3z"
              stroke="currentColor"
              strokeWidth="1.8"
              fill="rgba(255,255,255,0.10)"
            />
            <path
              d="M8.5 12l2.5 2.5 4.5-5"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
          <div>
            <div className="brand-title">Cyber Threat Detection</div>
            <div className="brand-subtitle">AI-Based Real-Time System</div>
          </div>
        </div>

        <nav className="side-nav">
          <a href="#overview">Overview</a>
          <a href="#alerts">Threat Alerts</a>
          <a href="#history">Detection History</a>
          <a href="#model">ML Model</a>
        </nav>

        <div className="sidebar-status">
          <div className="status-line">
            <span className={`status-dot ${monitoring ? "on" : "off"}`} />
            <span>{monitoring ? "Monitoring Active" : "Monitoring Stopped"}</span>
          </div>
          <dl>
            <div>
              <dt>Mode</dt>
              <dd>{status?.mode || "—"}</dd>
            </div>
            <div>
              <dt>Model</dt>
              <dd>{status?.model_loaded ? status.model_name || "Loaded" : "Not loaded"}</dd>
            </div>
            <div>
              <dt>Events Processed</dt>
              <dd>{formatNumber(status?.events_processed)}</dd>
            </div>
            <div>
              <dt>Uptime</dt>
              <dd>{formatUptime(status?.uptime_seconds)}</dd>
            </div>
            {status?.started_at && (
              <div>
                <dt>Started At</dt>
                <dd>{formatTime(status.started_at)}</dd>
              </div>
            )}
          </dl>
        </div>

        <div className="sidebar-user">
          <div>
            <div className="user-name">{user.username}</div>
            <div className="user-role">{user.role || "user"}</div>
          </div>
          <button className="btn btn-outline-light" onClick={handleLogout}>
            Logout
          </button>
        </div>
      </aside>

      {/* ---------------- Main content ---------------- */}
      <main className="main">
        <header className="page-header" id="overview">
          <div>
            <h1>Security Dashboard</h1>
            <p>
              AI-Based Real-Time Cyber Threat Detection System Using Machine Learning
              {lastUpdated && (
                <span className="updated-note">
                  {" "}
                  · Updated {lastUpdated.toLocaleTimeString()}
                </span>
              )}
            </p>
          </div>
          <div className="monitoring-controls">
            <label className="mode-label" htmlFor="mode-select">
              Mode
            </label>
            <select
              id="mode-select"
              value={mode}
              onChange={(e) => setMode(e.target.value)}
              disabled={monitoring || actionBusy}
            >
              <option value="demo">Demo (simulated traffic)</option>
              <option value="live">Live (packet capture)</option>
            </select>
            {!monitoring ? (
              <button
                className="btn btn-primary"
                onClick={handleStart}
                disabled={actionBusy}
              >
                {actionBusy
                  ? "Starting…"
                  : mode === "demo"
                    ? "Start Demo Monitoring"
                    : "Start Live Monitoring"}
              </button>
            ) : (
              <button className="btn btn-danger" onClick={handleStop} disabled={actionBusy}>
                {actionBusy ? "Stopping…" : "Stop Monitoring"}
              </button>
            )}
          </div>
        </header>

        {offlineError && <div className="alert-box error">{offlineError}</div>}
        {actionError && <div className="alert-box error">{actionError}</div>}
        {mode === "live" && !monitoring && (
          <div className="alert-box warning">
            Live mode captures real packets from your network interface and may need
            Administrator / sudo permission. Only monitor networks you own or are
            authorized to test.
          </div>
        )}
        {loading && !statistics && <p className="empty-text">Loading dashboard data…</p>}

        {/* Stat cards */}
        <div className="stat-grid">
          {statCards.map((card) => (
            <section className={`card stat-card stat-${card.color}`} key={card.label}>
              <span className="stat-value">{formatNumber(card.value)}</span>
              <span className="stat-label">{card.label}</span>
            </section>
          ))}
        </div>

        <Charts statistics={statistics} />

        <div id="alerts">
          <AlertsTable
            alerts={alerts}
            statusFilter={statusFilter}
            onStatusFilterChange={setStatusFilter}
            onUpdateStatus={handleUpdateAlert}
            updatingId={updatingId}
          />
        </div>

        <div id="history">
          <HistoryTable events={history} />
        </div>

        <div id="model">
          <ModelPanel model={model} />
        </div>

        <footer className="page-footer">
          Final Year Project — BS Computer Science, Government College University
          Faisalabad. Dashboard refreshes automatically every 3 seconds.
        </footer>
      </main>
    </div>
  );
}
