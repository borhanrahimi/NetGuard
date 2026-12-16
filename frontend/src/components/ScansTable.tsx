import { Fragment, useState } from "react";
import { api, type Scan, type ScanDetail } from "../api";
import { deviceName, formatDateTime } from "../format";
import { PortChips } from "./PortChips";

function seconds(scan: Scan): string {
  const ms = Date.parse(scan.finished_at) - Date.parse(scan.started_at);
  return `${(ms / 1000).toFixed(1)}s`;
}

export function ScansTable({ scans }: { scans: Scan[] }) {
  const [openId, setOpenId] = useState<number | null>(null);
  const [details, setDetails] = useState<Record<number, ScanDetail>>({});
  const [error, setError] = useState<string | null>(null);

  async function toggle(id: number) {
    if (openId === id) {
      setOpenId(null);
      return;
    }
    setOpenId(id);
    setError(null);
    if (!details[id]) {
      try {
        const detail = await api.scan(id);
        setDetails((current) => ({ ...current, [id]: detail }));
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      }
    }
  }

  return (
    <section aria-label="Scan history">
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Scan</th>
              <th>When</th>
              <th>Network</th>
              <th>Devices</th>
              <th>Ports checked</th>
              <th>Alerts</th>
              <th>Took</th>
            </tr>
          </thead>
          <tbody>
            {scans.map((s) => (
              <Fragment key={s.id}>
                <tr className="clickable" onClick={() => void toggle(s.id)}>
                  <td>
                    <button className="link" aria-expanded={openId === s.id}>
                      #{s.id}
                    </button>
                  </td>
                  <td>{formatDateTime(s.finished_at)}</td>
                  <td className="mono">{s.network}</td>
                  <td>{s.device_count}</td>
                  <td>{s.checked_ports ? s.checked_ports.length : "discovery only"}</td>
                  <td>{s.alert_count || <span className="muted">0</span>}</td>
                  <td>{seconds(s)}</td>
                </tr>
                {openId === s.id && (
                  <tr className="detail-row">
                    <td colSpan={7}>
                      {error ? (
                        <p className="error-text">{error}</p>
                      ) : !details[s.id] ? (
                        <p className="muted">Loading…</p>
                      ) : (
                        <ul className="scan-hosts">
                          {details[s.id].hosts.map((h) => (
                            <li key={h.ip}>
                              <span className="mono">{h.ip}</span>
                              <span>{deviceName(h)}</span>
                              <PortChips ports={s.checked_ports ? h.open_ports : null} />
                            </li>
                          ))}
                        </ul>
                      )}
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
