import { formatConfidence, formatTime } from "../utils.js";

// Shows information about the machine-learning model reported by /api/model.
// The panel is honest about demo/synthetic models: if the backend says the
// model is a demo model (or no model is loaded), that note is displayed
// clearly instead of pretending real evaluation results exist.
export default function ModelPanel({ model }) {
  if (!model) {
    return (
      <section className="card">
        <h2>Machine Learning Model</h2>
        <p className="empty-text">Model information is not available yet.</p>
      </section>
    );
  }

  const metrics = model.metrics && typeof model.metrics === "object" ? model.metrics : null;
  const metricOrder = ["accuracy", "precision", "recall", "f1_score", "confusion_matrix", "test_samples"];
  const metricEntries = metrics
    ? metricOrder
        .filter((name) => metrics[name] !== null && metrics[name] !== undefined && metrics[name] !== "")
        .map((name) => [name, metrics[name]])
    : [];

  function formatMetric(name, value) {
    if (name === "confusion_matrix" && Array.isArray(value)) {
      const flat = value.flat();
      return flat.length === 4
        ? `TN ${flat[0].toLocaleString()} · FP ${flat[1].toLocaleString()} · FN ${flat[2].toLocaleString()} · TP ${flat[3].toLocaleString()}`
        : flat.join(", ");
    }
    if (name === "test_samples") return Number(value).toLocaleString();
    if (typeof value === "number") return formatConfidence(value);
    return String(value);
  }
  const features = Array.isArray(model.features) ? model.features : [];

  return (
    <section className="card">
      <div className="card-header">
        <h2>Machine Learning Model</h2>
        <span className={`badge ${model.model_loaded ? "badge-status-resolved" : "badge-sev-high"}`}>
          {model.model_loaded ? "Model Loaded" : "No Model Loaded"}
        </span>
      </div>

      <dl className="model-details">
        <div>
          <dt>Model</dt>
          <dd>{model.model_name || "—"}</dd>
        </div>
        <div>
          <dt>Version</dt>
          <dd>{model.version || "—"}</dd>
        </div>
        <div>
          <dt>Dataset</dt>
          <dd>{model.dataset || "—"}</dd>
        </div>
        <div>
          <dt>Trained At</dt>
          <dd>{model.trained_at ? formatTime(model.trained_at) : "—"}</dd>
        </div>
        {features.length > 0 && (
          <div>
            <dt>Input Features</dt>
            <dd>
              {features.length} feature{features.length === 1 ? "" : "s"}:{" "}
              {features.slice(0, 8).join(", ")}
              {features.length > 8 ? ", …" : ""}
            </dd>
          </div>
        )}
      </dl>

      {metricEntries.length > 0 ? (
        <div className="metrics-grid">
          {metricEntries.map(([name, value]) => (
            <div className="metric-box" key={name}>
              <span className="metric-name">{name.replace(/_/g, " ")}</span>
              <span className="metric-value">{formatMetric(name, value)}</span>
            </div>
          ))}
        </div>
      ) : (
        <p className="empty-text">
          No evaluation metrics are available yet. Accuracy, precision, recall and F1-score
          will appear here after the model is trained and evaluated on a real dataset.
        </p>
      )}

      {model.note && <div className="alert-box warning">{model.note}</div>}
    </section>
  );
}
