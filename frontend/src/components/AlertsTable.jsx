import { useMemo, useState } from "react";
import { badgeClass, formatConfidence, formatTime } from "../utils.js";

// Alerts table with status filter, IP search, and Acknowledge / Resolve
// actions. Filtering by status is done by the backend (?status=...), while
// the IP search filters the already-loaded rows in the browser.
export default function AlertsTable({
  alerts,
  statusFilter,
  onStatusFilterChange,
  onUpdateStatus,
  updatingId,
}) {
  const [search, setSearch] = useState("");

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return alerts;
    return alerts.filter(
      (a) =>
        String(a.source_ip || "").toLowerCase().includes(q) ||
        String(a.destination_ip || "").toLowerCase().includes(q)
    );
  }, [alerts, search]);

  return (
    <section className="card">
      <div className="card-header">
        <h2>Threat Alerts</h2>
        <div className="table-controls">
          <input
            type="search"
            placeholder="Search by IP address…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Search alerts by IP address"
          />
          <select
            value={statusFilter}
            onChange={(e) => onStatusFilterChange(e.target.value)}
            aria-label="Filter alerts by status"
          >
            <option value="">All statuses</option>
            <option value="New">New</option>
            <option value="Acknowledged">Acknowledged</option>
            <option value="Resolved">Resolved</option>
          </select>
        </div>
      </div>

      {visible.length === 0 ? (
        <p className="empty-text">
          No alerts to show yet. Start monitoring and detected threats will appear here.
        </p>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Protocol / Port</th>
                <th>Predicted Class</th>
                <th>Confidence</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((alert) => (
                <tr key={alert.id}>
                  <td className="nowrap">{formatTime(alert.timestamp)}</td>
                  <td className="mono">{alert.source_ip || "—"}</td>
                  <td className="mono">{alert.destination_ip || "—"}</td>
                  <td>
                    {alert.protocol || "—"}
                    {alert.dst_port ? ` / ${alert.dst_port}` : ""}
                  </td>
                  <td>
                    <span className={`badge badge-class-${badgeClass(alert.predicted_class)}`}>
                      {alert.predicted_class || "Unknown"}
                    </span>
                  </td>
                  <td>{formatConfidence(alert.confidence)}</td>
                  <td>
                    <span className={`badge badge-sev-${badgeClass(alert.severity)}`}>
                      {alert.severity || "—"}
                    </span>
                  </td>
                  <td>
                    <span className={`badge badge-status-${badgeClass(alert.status)}`}>
                      {alert.status || "New"}
                    </span>
                  </td>
                  <td className="nowrap">
                    {alert.status !== "Acknowledged" && alert.status !== "Resolved" && (
                      <button
                        className="btn btn-small"
                        disabled={updatingId === alert.id}
                        onClick={() => onUpdateStatus(alert.id, "Acknowledged")}
                      >
                        Acknowledge
                      </button>
                    )}{" "}
                    {alert.status !== "Resolved" && (
                      <button
                        className="btn btn-small btn-success"
                        disabled={updatingId === alert.id}
                        onClick={() => onUpdateStatus(alert.id, "Resolved")}
                      >
                        Resolve
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
