import { useCallback, useEffect, useState } from "react";
import { api, type Alert, type Device, type Scan, type Summary } from "./api";
import { AlertsTimeline } from "./components/AlertsTimeline";
import { DevicesTable } from "./components/DevicesTable";
import { ScansTable } from "./components/ScansTable";
import { SummaryCards } from "./components/SummaryCards";
import { formatDateTime, timeAgo } from "./format";

// `netguard watch` keeps adding scans, so the page refreshes itself.
export const REFRESH_MS = 30_000;

type Tab = "devices" | "alerts" | "scans";

const TABS: Tab[] = ["devices", "alerts", "scans"];

/** The tab named in the URL (#alerts), so a tab can be bookmarked or shared. */
function tabFromHash(): Tab {
  const name = window.location.hash.slice(1);
  return (TABS as string[]).includes(name) ? (name as Tab) : "devices";
}

interface Data {
  summary: Summary;
  devices: Device[];
  alerts: Alert[];
  scans: Scan[];
}

export default function App() {
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>(tabFromHash);

  function selectTab(next: Tab) {
    setTab(next);
    window.history.replaceState(null, "", `#${next}`);
  }

  const load = useCallback(async () => {
    try {
      const [summary, devices, alerts, scans] = await Promise.all([
        api.summary(),
        api.devices(),
        api.alerts(),
        api.scans(),
      ]);
      setData({ summary, devices, alerts, scans });
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    // Fetching from the API is the external system this effect syncs with, and
    // `load` only sets state after its requests finish, never synchronously.
    // oxlint-disable-next-line react/set-state-in-effect
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(timer);
  }, [load]);

  const latest = data?.summary.latest_scan;
  const network = data?.summary.network;
  const tabs: { id: Tab; label: string; count?: number }[] = data
    ? [
        { id: "devices", label: "Devices", count: data.devices.length },
        { id: "alerts", label: "Alerts", count: data.alerts.length },
        { id: "scans", label: "Scan history", count: data.scans.length },
      ]
    : [];

  return (
    <div className="app">
      <header className="header">
        <div>
          <h1>NetGuard</h1>
          {latest && (
            <p className="muted">
              {network && network.name !== latest.network ? `${network.name} · ` : ""}
              {latest.network} · last scan{" "}
              <span title={formatDateTime(latest.finished_at)}>{timeAgo(latest.finished_at)}</span>
            </p>
          )}
        </div>
        <button onClick={() => void load()}>Refresh</button>
      </header>

      {error && (
        <div className="banner" role="alert">
          Can't load data from the NetGuard API ({error}). Is <code>netguard serve</code> running?
        </div>
      )}

      {!data ? (
        !error && <p className="muted">Loading…</p>
      ) : !latest ? (
        <div className="empty-state">
          <h2>No scans yet</h2>
          <p>
            Run <code>netguard check</code> in a terminal to scan your network, then{" "}
            <code>netguard baseline save</code> to mark it as normal. This page updates by itself.
          </p>
        </div>
      ) : (
        <main>
          <SummaryCards summary={data.summary} />

          <div className="tabs" role="tablist">
            {tabs.map((t) => (
              <button
                key={t.id}
                role="tab"
                aria-selected={tab === t.id}
                onClick={() => selectTab(t.id)}
              >
                {t.label} <span className="count">{t.count}</span>
              </button>
            ))}
          </div>

          {tab === "devices" && (
            <DevicesTable devices={data.devices} hasBaseline={data.summary.baseline_devices > 0} />
          )}
          {tab === "alerts" && <AlertsTimeline alerts={data.alerts} />}
          {tab === "scans" && <ScansTable scans={data.scans} />}
        </main>
      )}

      <footer className="muted small">
        NetGuard {data?.summary.version} · Only monitor networks you own or have permission to test.
      </footer>
    </div>
  );
}
