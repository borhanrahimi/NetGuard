import { useMemo, useState } from "react";
import type { Alert, Severity } from "../api";
import { dayLabel, formatTime } from "../format";
import { SeverityBadge } from "./SeverityBadge";

const RANK: Record<Severity, number> = { info: 0, warning: 1, critical: 2 };

const LEVELS: { value: Severity; label: string }[] = [
  { value: "info", label: "All" },
  { value: "warning", label: "Warning and up" },
  { value: "critical", label: "Critical" },
];

export function AlertsTimeline({ alerts }: { alerts: Alert[] }) {
  const [level, setLevel] = useState<Severity>("info");

  // Alerts arrive newest first; group them by local calendar day.
  const days = useMemo(() => {
    const groups = new Map<string, Alert[]>();
    for (const alert of alerts) {
      if (RANK[alert.severity] < RANK[level]) continue;
      const label = dayLabel(alert.created_at);
      groups.set(label, [...(groups.get(label) ?? []), alert]);
    }
    return [...groups.entries()];
  }, [alerts, level]);

  return (
    <section aria-label="Alerts">
      <div className="toolbar">
        <div className="segmented" role="group" aria-label="Filter alerts">
          {LEVELS.map((l) => (
            <button
              key={l.value}
              aria-pressed={level === l.value}
              onClick={() => setLevel(l.value)}
            >
              {l.label}
            </button>
          ))}
        </div>
      </div>

      {days.length === 0 ? (
        <p className="empty">No alerts at this level.</p>
      ) : (
        days.map(([day, items]) => (
          <div key={day} className="day">
            <h3>{day}</h3>
            <ol className="timeline">
              {items.map((a) => (
                <li key={a.id} className={`timeline-item severity-${a.severity}`}>
                  <time dateTime={a.created_at}>{formatTime(a.created_at)}</time>
                  <SeverityBadge severity={a.severity} />
                  <span className="message">{a.message}</span>
                  <span className="muted small">scan #{a.scan_id}</span>
                </li>
              ))}
            </ol>
          </div>
        ))
      )}
    </section>
  );
}
