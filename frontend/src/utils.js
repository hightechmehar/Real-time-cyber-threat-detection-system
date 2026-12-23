// Small formatting helpers shared by the dashboard components.

// "2026-12-12T21:40:05" -> "12 Dec 2026, 9:40:05 PM" (falls back to raw text)
export function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(undefined, {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
  });
}

// Model confidence may arrive as 0.93 or as 93. Always display a percentage.
export function formatConfidence(value) {
  if (value === null || value === undefined || value === "") return "—";
  const num = Number(value);
  if (Number.isNaN(num)) return String(value);
  const pct = num <= 1 ? num * 100 : num;
  return `${pct.toFixed(1)}%`;
}

export function formatNumber(value) {
  const num = Number(value);
  return Number.isNaN(num) ? "0" : num.toLocaleString();
}

// Seconds -> "1h 5m 20s" style uptime text.
export function formatUptime(seconds) {
  const total = Number(seconds);
  if (!total || Number.isNaN(total)) return "0s";
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = Math.floor(total % 60);
  if (h > 0) return `${h}h ${m}m ${s}s`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

// CSS class suffix for a severity / class badge, e.g. "High" -> "high".
export function badgeClass(value) {
  return String(value || "unknown").toLowerCase().replace(/\s+/g, "-");
}
