import { useRef, useCallback, useSyncExternalStore, useEffect, useState } from "react";
import { api, auth } from "./api";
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

function useSection<T>(name: string, request: () => Promise<T>, refresh: number) {
  const [state, setState] = useState<{ value?: T; updated?: string; failed: boolean }>({
    failed: false,
  });
  useEffect(() => {
    let active = true;
    void request().then(
      (value) => {
        if (active) setState({ value, updated: new Date().toISOString(), failed: false });
      },
      () => {
        if (active) setState((previous) => ({ ...previous, failed: true }));
      },
    );
    return () => {
      active = false;
    };
    // Each refresh deliberately repeats the same request.
    // oxlint-disable-next-line react/exhaustive-effect-dependencies
  }, [refresh, request]);
  const warning = state.updated
    ? name + " data is stale. Last updated " + formatDateTime(state.updated) + "."
    : name + " unavailable.";
  return { value: state.value, warning: state.failed ? warning : null };
}

// Re-read through the previously loaded boundary so new rows cannot push
// older ones out of the visible window during a refresh.
function useHistory<T extends { id: number }>(
  name: string,
  fetchPage: (limit: number, cursor?: number) => Promise<T[]>,
  size: number,
  refresh: number,
) {
  const [boundary, setBoundary] = useState<number>();
  const previous = useRef<{ boundary?: number; oldest?: number }>({});
  const load = useCallback(async () => {
    const through =
      boundary && previous.current.boundary === boundary ? previous.current.oldest : undefined;
    const rows: T[] = [];
    let cursor: number | undefined;
    for (;;) {
      const page = await fetchPage(size + 1, cursor);
      const more = page.length > size;
      const visible = page.slice(0, size);
      rows.push(...visible);
      const end = visible.findIndex((row) => row.id === through);
      if (end >= 0) {
        const next = page[end + 1]?.id;
        return {
          rows: rows.slice(0, rows.length - visible.length + end + 1),
          more: next !== undefined,
          next,
          boundary,
        };
      }
      if (!more || !boundary || (!through && visible.some((row) => row.id === boundary)))
        return { rows, more, next: page[size]?.id, boundary };
      const last = visible[visible.length - 1].id;
      if (last === cursor) throw new Error("Cursor did not advance");
      cursor = last;
    }
  }, [boundary, fetchPage, size]);
  const section = useSection(name, load, refresh);
  useEffect(() => {
    previous.current = {
      boundary: section.value?.boundary,
      oldest: section.value?.rows.at(-1)?.id,
    };
  }, [section.value]);
  return {
    warning: section.warning,
    value: section.value?.rows,
    more: section.value?.more,
    older: () => {
      setBoundary(section.value?.next);
    },
  };
}

export default function App() {
  const status = useSyncExternalStore(auth.subscribe, auth.status);
  const [failed, setFailed] = useState(false);
  if (status !== "locked") return <Dashboard signedIn={status === "signedIn"} />;
  return (
    <main className="app">
      <h1>NetGuard</h1>
      <form
        className="toolbar"
        onSubmit={async (event) => {
          event.preventDefault();
          const password = String(new FormData(event.currentTarget).get("password"));
          setFailed(false);
          try {
            await auth.login(password);
          } catch {
            setFailed(true);
          }
        }}
      >
        <label>
          Dashboard password{" "}
          <input name="password" type="password" autoComplete="current-password" required />
        </label>
        <button>Log in</button>
        {failed && <p role="alert">Login failed. Check your password and connection.</p>}
      </form>
    </main>
  );
}

function Dashboard({ signedIn }: { signedIn: boolean }) {
  const [refresh, setRefresh] = useState(0);
  const summary = useSection("Summary", api.summary, refresh);
  const devices = useSection("Devices", api.devices, refresh);
  const alerts = useHistory("Alerts", api.alerts, 200, refresh);
  const scans = useHistory("Scan history", api.scans, 100, refresh);
  const sections = { devices, alerts, scans };
  const warnings = [summary, devices, alerts, scans]
    .map((section) => section.warning)
    .filter(Boolean);
  const [tab, setTab] = useState<Tab>(tabFromHash);

  function selectTab(next: Tab) {
    setTab(next);
    window.history.replaceState(null, "", `#${next}`);
  }

  useEffect(() => {
    const timer = setInterval(() => setRefresh((n) => n + 1), REFRESH_MS);
    return () => clearInterval(timer);
  }, []);
  const latest = summary.value?.latest_scan;
  const network = summary.value?.network;
  const tabs: { id: Tab; label: string; count?: number }[] = [
    { id: "devices", label: "Devices", count: devices.value?.length },
    { id: "alerts", label: "Alerts", count: alerts.value?.length },
    { id: "scans", label: "Scan history", count: scans.value?.length },
  ];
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
        {signedIn && (
          <button onClick={() => auth.logout().catch(() => window.alert("Logout failed. Retry."))}>
            Log out
          </button>
        )}
        <button onClick={() => setRefresh((n) => n + 1)}>Refresh</button>
      </header>

      {warnings.length > 0 && (
        <div className="banner" role="alert">
          {warnings.map((message) => (
            <div key={message}>{message}</div>
          ))}
          {warnings.length === 4 && (
            <>
              Is <code>netguard serve</code> running?
            </>
          )}
        </div>
      )}
      {summary.value && !latest && !summary.warning ? (
        <div className="empty-state">
          <h2>No scans yet</h2>
          <p>
            Run <code>netguard check</code> in a terminal to scan your network, then{" "}
            <code>netguard baseline save</code> to mark it as normal. This page updates by itself.
          </p>
        </div>
      ) : (
        <main>
          {summary.value && latest && <SummaryCards summary={summary.value} />}

          <div className="tabs" role="tablist">
            {tabs.map((t) => (
              <button
                key={t.id}
                role="tab"
                aria-selected={tab === t.id}
                onClick={() => selectTab(t.id)}
              >
                {t.label}{" "}
                <span className="count">
                  {t.count}
                  {t.id !== "devices" && t.count !== undefined ? " loaded" : ""}
                </span>
              </button>
            ))}
          </div>

          {!sections[tab].value && !sections[tab].warning && <p className="muted">Loading…</p>}
          {tab === "devices" && devices.value && (
            <DevicesTable
              devices={devices.value}
              actions={
                signedIn
                  ? {
                      summary: summary.warning || devices.warning ? undefined : summary.value,
                      refresh: () => setRefresh((n) => n + 1),
                    }
                  : undefined
              }
              hasBaseline={(summary.value?.baseline_devices ?? 0) > 0}
            />
          )}
          {tab === "alerts" && alerts.value && <AlertsTimeline alerts={alerts.value} />}
          {tab === "scans" && scans.value && <ScansTable scans={scans.value} />}
          {tab !== "devices" && sections[tab].more && (
            <button
              onClick={sections[tab].warning ? () => setRefresh((n) => n + 1) : sections[tab].older}
            >
              Load older
            </button>
          )}
        </main>
      )}

      <footer className="muted small">
        NetGuard {summary.value?.version} · Only monitor networks you own or have permission to
        test.
      </footer>
    </div>
  );
}
