import type { Severity, Summary } from "../api";
import { timeAgo } from "../format";

const ORDER: Severity[] = ["critical", "warning", "info"];

export function SummaryCards({ summary }: { summary: Summary }) {
  const alerts = summary.latest_alerts;
  const total = alerts.critical + alerts.warning + alerts.info;
  const status: Severity | "ok" = alerts.critical ? "critical" : alerts.warning ? "warning" : "ok";

  return (
    <section className="cards" aria-label="Summary">
      <div className={`card status-${status}`}>
        <h2>Latest check</h2>
        <p className="card-value">
          {total === 0 ? "All clear" : `${total} alert${total === 1 ? "" : "s"}`}
        </p>
        <p className="card-detail">
          {total === 0
            ? "nothing unusual found"
            : ORDER.filter((s) => alerts[s] > 0)
                .map((s) => `${alerts[s]} ${s}`)
                .join(" · ")}
        </p>
      </div>
      <div className="card">
        <h2>Devices online</h2>
        <p className="card-value">{summary.online_devices}</p>
        <p className="card-detail">of {summary.known_devices} ever seen</p>
      </div>
      <div className="card">
        <h2>Open ports</h2>
        <p className="card-value">{summary.open_ports}</p>
        <p className="card-detail">on devices online now</p>
      </div>
      <div className="card">
        <h2>Baseline</h2>
        <p className="card-value">{summary.baseline_devices}</p>
        <p className="card-detail">
          {summary.baseline_saved_at
            ? `${summary.network ? `on ${summary.network.name}` : "known devices"} · saved ${timeAgo(summary.baseline_saved_at)}`
            : "not saved for this network yet: run netguard baseline save"}
        </p>
      </div>
    </section>
  );
}
