// ---------------------------------------------------------------------------
// api.js — all communication with the Flask backend lives in this one file.
// The Vite dev server proxies "/api" to http://127.0.0.1:5000, so we only
// use relative URLs here.
// ---------------------------------------------------------------------------

const TOKEN_KEY = "ctd_token";
const USER_KEY = "ctd_user";

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function getStoredUser() {
  try {
    const raw = localStorage.getItem(USER_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function storeSession(token, user) {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearSession() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

// Central request helper: adds JSON headers + auth token, parses the JSON
// response, and throws an Error with a readable message on failure.
async function request(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  const token = getToken();
  if (token) headers["Authorization"] = `Bearer ${token}`;

  let response;
  try {
    response = await fetch(path, { ...options, headers });
  } catch {
    // fetch only rejects on network failure => backend is probably not running.
    throw new Error(
      "Cannot reach the backend server. Please start the Flask backend first (python app.py), then refresh this page."
    );
  }

  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  if (!response.ok) {
    const message =
      (data && (data.error || data.message)) ||
      `Request failed with status ${response.status}.`;
    const err = new Error(message);
    err.status = response.status;
    throw err;
  }
  return data;
}

// --- Authentication ---------------------------------------------------------
export function login(username, password) {
  return request("/api/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
}

// --- Monitoring -------------------------------------------------------------
export function fetchStatus() {
  return request("/api/status");
}

export function startMonitoring(mode) {
  return request("/api/monitoring/start", {
    method: "POST",
    body: JSON.stringify({ mode }),
  });
}

export function stopMonitoring() {
  return request("/api/monitoring/stop", { method: "POST" });
}

// --- Alerts, history, statistics, model ------------------------------------
export function fetchAlerts(limit = 50, status = "") {
  const params = new URLSearchParams({ limit: String(limit) });
  if (status) params.set("status", status);
  return request(`/api/alerts?${params.toString()}`);
}

export function updateAlertStatus(id, status) {
  return request(`/api/alerts/${id}/status`, {
    method: "PATCH",
    body: JSON.stringify({ status }),
  });
}

export function fetchHistory(limit = 100) {
  return request(`/api/events/history?limit=${limit}`);
}

export function fetchStatistics() {
  return request("/api/statistics");
}

export function fetchModel() {
  return request("/api/model");
}
