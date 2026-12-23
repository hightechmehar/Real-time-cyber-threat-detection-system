# Frontend — AI-Based Real-Time Cyber Threat Detection System

React + Vite dashboard for the Final Year Project. Plain CSS only — no
Tailwind and no chart library (charts are built with CSS bars).

## How to run

First start the Flask backend (it must be listening on `http://127.0.0.1:5000`),
then in this `frontend` folder:

```bash
npm install
npm run dev
```

Open the address Vite prints, normally <http://localhost:5173>.

Demo login: username `admin`, password `admin123`.

To create a production build:

```bash
npm run build
```

## How it connects to the backend

`vite.config.js` runs the dev server on port **5173** and proxies every
`/api` request to the Flask backend at `http://127.0.0.1:5000`. That is why
the React code only calls relative URLs such as `fetch("/api/status")` and
there are no CORS problems during development.

All API calls live in `src/api.js`:

| Function | Backend endpoint |
|---|---|
| `login()` | `POST /api/login` |
| `fetchStatus()` | `GET /api/status` |
| `startMonitoring(mode)` | `POST /api/monitoring/start` |
| `stopMonitoring()` | `POST /api/monitoring/stop` |
| `fetchAlerts(limit, status)` | `GET /api/alerts` |
| `updateAlertStatus(id, status)` | `PATCH /api/alerts/<id>/status` |
| `fetchHistory(limit)` | `GET /api/events/history` |
| `fetchStatistics()` | `GET /api/statistics` |
| `fetchModel()` | `GET /api/model` |

## Features

- **Login screen** with demo-credentials hint; token and user are stored in
  `localStorage`, with a Logout button in the sidebar.
- **Monitoring controls**: Demo / Live mode selector, Start and Stop buttons,
  live status indicator, mode, model, events processed and uptime in the
  sidebar. If Live mode fails (for example, no packet-capture permission),
  the backend error is shown with guidance.
- **Stat cards**: total events, total alerts, normal, suspicious, malicious.
- **Charts**: alerts by severity (Low/Medium/High/Critical) and traffic
  class distribution, drawn as CSS bars.
- **Threat alerts table**: time, source/destination IP, protocol/port,
  predicted class, confidence %, severity badge, status, plus
  Acknowledge/Resolve actions, status filter and search by IP.
- **Detection history table**: recent classified events with packet/byte counts.
- **Model panel**: model name, version, dataset, trained date, feature list
  and evaluation metrics when the backend provides them. If the model is a
  demo/synthetic model or no model is loaded, the backend's honest note is
  displayed instead of invented results.
- **Auto-refresh**: the dashboard polls the backend every 3 seconds while
  logged in. If the backend is offline, a clear banner explains how to
  start it, and the dashboard reconnects automatically.
- **Responsive layout** for laptop and mobile screens; dark sidebar,
  severity colours (green/yellow/orange/red), no external images or fonts.

## Project structure

```
frontend/
├── index.html
├── package.json
├── vite.config.js          # port 5173 + /api proxy to Flask (5000)
├── README_FRONTEND.md
└── src/
    ├── main.jsx            # React entry point
    ├── App.jsx             # dashboard layout, polling, monitoring controls
    ├── api.js              # every backend API call
    ├── utils.js            # time / confidence / number formatting helpers
    ├── styles.css          # all styling (plain CSS)
    └── components/
        ├── Login.jsx
        ├── Charts.jsx          # CSS bar charts
        ├── AlertsTable.jsx
        ├── HistoryTable.jsx
        └── ModelPanel.jsx
```

## Viva notes (likely questions)

- **Why React?** It is a component-based library, so the dashboard is split
  into reusable components (alerts table, charts, model panel). When state
  changes, React re-renders only what changed.
- **How does the dashboard stay "real-time"?** It polls the Flask REST API
  every 3 seconds with `setInterval` inside `useEffect`, then updates React
  state with the fresh JSON.
- **How do frontend and backend communicate?** Through REST API endpoints
  returning JSON. During development Vite proxies `/api` to Flask on
  port 5000.
- **Where is the login token kept?** In `localStorage`, and it is sent as an
  `Authorization: Bearer <token>` header by `src/api.js`.
- **Why no chart library?** The required charts are simple bar charts, so
  CSS bars keep the project light and easy to explain.
