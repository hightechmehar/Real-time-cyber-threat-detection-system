import { formatNumber } from "../utils.js";

// Simple bar chart built with plain divs (no chart library needed).
// Each row: label, a horizontal bar whose width is relative to the largest
// value, and the numeric count.
function BarChart({ title, rows }) {
  const max = Math.max(1, ...rows.map((r) => Number(r.value) || 0));
  return (
    <section className="card chart-card">
      <h2>{title}</h2>
      <div className="bar-chart">
        {rows.map((row) => (
          <div className="bar-row" key={row.label}>
            <span className="bar-label">{row.label}</span>
            <div className="bar-track">
              <div
                className={`bar-fill bar-${row.color}`}
                style={{ width: `${((Number(row.value) || 0) / max) * 100}%` }}
              />
            </div>
            <span className="bar-value">{formatNumber(row.value)}</span>
          </div>
        ))}
      </div>
    </section>
  );
}

// Severity distribution + traffic-class distribution, fed by /api/statistics.
export default function Charts({ statistics }) {
  const sev = statistics?.alerts_by_severity || {};
  const severityRows = [
    { label: "Low", value: sev.Low || 0, color: "green" },
    { label: "Medium", value: sev.Medium || 0, color: "yellow" },
    { label: "High", value: sev.High || 0, color: "orange" },
    { label: "Critical", value: sev.Critical || 0, color: "red" },
  ];
  const classRows = [
    { label: "Normal", value: statistics?.normal_count || 0, color: "green" },
    { label: "Suspicious", value: statistics?.suspicious_count || 0, color: "yellow" },
    { label: "Malicious", value: statistics?.malicious_count || 0, color: "red" },
  ];
  return (
    <div className="charts-grid">
      <BarChart title="Alerts by Severity" rows={severityRows} />
      <BarChart title="Traffic Class Distribution" rows={classRows} />
    </div>
  );
}
