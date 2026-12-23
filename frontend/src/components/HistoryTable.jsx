import { badgeClass, formatConfidence, formatNumber, formatTime } from "../utils.js";

// Recent detection history: every classified network event (normal traffic
// included), most recent first, as returned by /api/events/history.
export default function HistoryTable({ events }) {
  return (
    <section className="card">
      <div className="card-header">
        <h2>Detection History</h2>
        <span className="card-subtitle">Most recent classified events</span>
      </div>
      {events.length === 0 ? (
        <p className="empty-text">
          No events recorded yet. Processed traffic will be listed here once monitoring runs.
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
                <th>Packets</th>
                <th>Bytes</th>
                <th>Predicted Class</th>
                <th>Confidence</th>
                <th>Severity</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => (
                <tr key={event.id}>
                  <td className="nowrap">{formatTime(event.timestamp)}</td>
                  <td className="mono">
                    {event.source_ip || "—"}
                    {event.src_port ? `:${event.src_port}` : ""}
                  </td>
                  <td className="mono">
                    {event.destination_ip || "—"}
                    {event.dst_port ? `:${event.dst_port}` : ""}
                  </td>
                  <td>
                    {event.protocol || "—"}
                    {event.dst_port ? ` / ${event.dst_port}` : ""}
                  </td>
                  <td>{formatNumber(event.packet_count)}</td>
                  <td>{formatNumber(event.byte_count)}</td>
                  <td>
                    <span className={`badge badge-class-${badgeClass(event.predicted_class)}`}>
                      {event.predicted_class || "Unknown"}
                    </span>
                  </td>
                  <td>{formatConfidence(event.confidence)}</td>
                  <td>
                    <span className={`badge badge-sev-${badgeClass(event.severity)}`}>
                      {event.severity || "—"}
                    </span>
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
