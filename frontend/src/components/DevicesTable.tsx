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
  const text = [
    device.ip,
    device.mac,
    device.name,
    device.mdns_name,
    device.hostname,
    device.vendor,
    device.device_type,
  ]
    .join(" ")
    .toLowerCase();
  return text.includes(query.toLowerCase());
}

/** The line under a device's name: its type and maker, e.g. "printer · HP Inc.". */
function DeviceDetails({ device }: { device: Device }) {
  const name = deviceName(device);
  const vendor = device.vendor === RANDOMIZED_VENDOR ? "private (randomized) MAC" : device.vendor;
  const parts = [device.device_type, vendor !== name ? vendor : null].filter(Boolean);
  if (parts.length === 0) return null;
  return <div className="muted small">{parts.join(" · ")}</div>;
}

export function DevicesTable({
  devices,
  hasBaseline,
}: {
  devices: Device[];
  hasBaseline: boolean;
}) {
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");

  const shown = useMemo(
    () =>
      devices
        .filter((d) => matches(d, filter, query))
        .sort((a, b) => Number(b.online) - Number(a.online) || ipToNumber(a.ip) - ipToNumber(b.ip)),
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
                    <DeviceDetails device={d} />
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
