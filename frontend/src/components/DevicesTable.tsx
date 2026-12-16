import { useMemo, useState } from "react";
import type { Device } from "../api";
import { deviceName, ipToNumber, RANDOMIZED_VENDOR, timeAgo } from "../format";
import { PortChips } from "./PortChips";

type Filter = "all" | "online" | "new" | "risky";

const FILTERS: { value: Filter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "online", label: "Online" },
  { value: "new", label: "Not in baseline" },
  { value: "risky", label: "Risky ports" },
];

function matches(device: Device, filter: Filter, query: string): boolean {
  if (filter === "online" && !device.online) return false;
  if (filter === "new" && device.in_baseline) return false;
  if (filter === "risky" && !device.open_ports?.some((p) => p.risk)) return false;
  if (!query) return true;
  const text = [device.ip, device.mac, device.hostname, device.vendor].join(" ").toLowerCase();
  return text.includes(query.toLowerCase());
}

export function DevicesTable({ devices, hasBaseline }: { devices: Device[]; hasBaseline: boolean }) {
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");

  const shown = useMemo(
    () =>
      devices
        .filter((d) => matches(d, filter, query))
        .sort(
          (a, b) => Number(b.online) - Number(a.online) || ipToNumber(a.ip) - ipToNumber(b.ip),
        ),
    [devices, filter, query],
  );

  return (
    <section aria-label="Devices">
      <div className="toolbar">
        <input
          type="search"
          placeholder="Search IP, MAC, name, vendor"
          aria-label="Search devices"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <div className="segmented" role="group" aria-label="Filter devices">
          {FILTERS.map((f) => (
            <button
              key={f.value}
              aria-pressed={filter === f.value}
              onClick={() => setFilter(f.value)}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {shown.length === 0 ? (
        <p className="empty">No devices match.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Status</th>
                <th>Device</th>
                <th>IP</th>
                <th>MAC</th>
                <th>Open ports</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((d) => (
                <tr key={d.mac}>
                  <td>
                    <span className={`dot ${d.online ? "online" : "offline"}`} />
                    {d.online ? "Online" : "Offline"}
                  </td>
                  <td>
                    <div className="device-name">
                      {deviceName(d)}
                      {hasBaseline && !d.in_baseline && <span className="badge new">new</span>}
                    </div>
                    {d.vendor !== deviceName(d) && (
                      <div className="muted small">
                        {d.vendor === RANDOMIZED_VENDOR ? "private (randomized) MAC" : d.vendor}
                      </div>
                    )}
                  </td>
                  <td className="mono">{d.ip}</td>
                  <td className="mono small">{d.mac}</td>
                  <td>
                    <PortChips ports={d.open_ports} />
                  </td>
                  <td title={d.last_seen}>{timeAgo(d.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
