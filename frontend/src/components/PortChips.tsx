import type { Port } from "../api";

export function PortChips({ ports }: { ports: Port[] | null }) {
  if (ports === null) return <span className="muted">not checked</span>;
  if (ports.length === 0) return <span className="muted">none</span>;
  return (
    <span className="chips">
      {ports.map((p) => (
        <span
          key={p.port}
          className={`chip ${p.risk ? `risk-${p.risk}` : ""}`}
          title={p.risk_reason ?? p.service ?? undefined}
        >
          {p.port}
          {p.service && <span className="chip-service"> {p.service}</span>}
        </span>
      ))}
    </span>
  );
}
