import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, type Alert, type Device, type Scan, type ScanDetail, type Summary } from "./api";
import App from "./App";

const scan: Scan = {
  id: 7,
  network: "192.168.1.0/24",
  started_at: "2026-12-16T11:59:50Z",
  finished_at: "2026-12-16T12:00:00Z",
  device_count: 2,
  checked_ports: [23, 80, 443],
  alert_count: 2,
  network_id: 1,
};

const summary: Summary = {
  version: "0.1.0",
  latest_scan: scan,
  network: {
    id: 1,
    name: "Home",
    cidr: "192.168.1.0/24",
    gateway_mac: "dc:08:da:d2:14:11",
    created_at: "2026-12-15T12:00:00Z",
    baseline_devices: 2,
  },
  known_devices: 3,
  online_devices: 2,
  baseline_devices: 2,
  baseline_saved_at: "2026-12-15T12:00:00Z",
  open_ports: 3,
  latest_alerts: { critical: 1, warning: 1, info: 0 },
};

const devices: Device[] = [
  {
    mac: "dc:08:da:d2:14:11",
    ip: "192.168.1.1",
    name: null,
    mdns_name: null,
    hostname: "router.lan",
    vendor: "ASKEY COMPUTER CORP",
    device_type: "router",
    first_seen: "2026-12-15T12:00:00Z",
    last_seen: "2026-12-16T12:00:00Z",
    online: true,
    in_baseline: true,
    open_ports: [
      { port: 23, service: "telnet", risk: "critical", risk_reason: "unencrypted login" },
      { port: 80, service: "http", risk: null, risk_reason: null },
    ],
  },
  {
    mac: "ce:73:6d:1e:05:a7",
    ip: "192.168.1.68",
    name: null,
    mdns_name: null,
    hostname: "iphone.lan",
    vendor: "(randomized MAC)",
    device_type: null,
    first_seen: "2026-12-16T12:00:00Z",
    last_seen: "2026-12-16T12:00:00Z",
    online: true,
    in_baseline: false,
    open_ports: [],
  },
  {
    mac: "b4:e2:5b:68:e1:7d",
    ip: "192.168.1.91",
    name: null,
    mdns_name: null,
    hostname: null,
    vendor: "HP Inc.",
    device_type: null,
    first_seen: "2026-12-15T12:00:00Z",
    last_seen: "2026-12-15T12:00:00Z",
    online: false,
    in_baseline: true,
    open_ports: null,
  },
];

const alerts: Alert[] = [
  {
    id: 2,
    scan_id: 7,
    created_at: "2026-12-16T12:00:00Z",
    severity: "critical",
    kind: "port_opened",
    message: "New open port 23 (telnet) on 192.168.1.1",
    ip: "192.168.1.1",
    mac: "dc:08:da:d2:14:11",
    port: 23,
  },
  {
    id: 1,
    scan_id: 7,
    created_at: "2026-12-16T12:00:00Z",
    severity: "warning",
    kind: "new_device",
    message: "New device on the network: 192.168.1.68",
    ip: "192.168.1.68",
    mac: "ce:73:6d:1e:05:a7",
    port: null,
  },
];

const detail: ScanDetail = {
  ...scan,
  hosts: [
    {
      ip: "192.168.1.1",
      mac: devices[0].mac,
      name: null,
      hostname: "router.lan",
      vendor: null,
      open_ports: devices[0].open_ports!,
    },
  ],
  alerts,
};

function mockApi(overrides: Record<string, unknown> = {}) {
  const responses: Record<string, unknown> = {
    "/api/summary": summary,
    "/api/devices": devices,
    "/api/alerts": alerts,
    "/api/scans": [scan],
    "/api/scans/7": detail,
    ...overrides,
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      const path = url.split("?")[0];
      if (!(path in responses)) return new Response("not found", { status: 404 });
      return new Response(JSON.stringify(responses[path]), { status: 200 });
    }),
  );
}

beforeEach(() => {
  window.location.hash = "";
  mockApi();
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("App", () => {
  it("keeps stale alerts while refreshing the summary and clears the warning on recovery", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("tab", { name: /Alerts/ }));
    vi.spyOn(api, "alerts").mockRejectedValueOnce(new Error("offline"));
    vi.spyOn(api, "summary").mockResolvedValue({ ...summary, version: "updated" });
    const refresh = screen.getByRole("button", { name: "Refresh" });
    await user.click(refresh);
    expect(await screen.findByRole("alert")).toHaveTextContent(/Alerts.*stale.*Last updated/);
    expect(screen.getByText(/NetGuard updated/)).toBeInTheDocument();
    expect(screen.getByText(alerts[0].message)).toBeInTheDocument();
    await user.click(refresh);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("ignores an automatic response arriving after manual refresh", async () => {
    let finish!: (value: Summary) => void;
    vi.spyOn(api, "summary").mockReturnValueOnce(
      new Promise((resolve) => {
        finish = resolve;
      }),
    );
    render(<App />);
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await screen.findByText(/NetGuard 0.1.0/);
    await act(async () => finish({ ...summary, version: "old" }));
    expect(screen.getByText(/NetGuard 0.1.0/)).toBeInTheDocument();
  });

  it("shows devices when the first summary request fails", async () => {
    vi.spyOn(api, "summary").mockRejectedValueOnce(new Error("offline"));
    render(<App />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Summary unavailable");
    expect(await screen.findByText("router.lan")).toBeInTheDocument();
  });

  it("shows the summary and devices", async () => {
    render(<App />);

    expect(await screen.findByText("2 alerts")).toBeInTheDocument();
    expect(screen.getByText("1 critical · 1 warning")).toBeInTheDocument();
    expect(screen.getByText("router.lan")).toBeInTheDocument();
    expect(screen.getByText("HP Inc.", { selector: ".device-name" })).toBeInTheDocument();
    expect(screen.getByText("not checked")).toBeInTheDocument();
  });

  it("shows the network's name and each device's type", async () => {
    render(<App />);
    expect(await screen.findByText(/Home · 192\.168\.1\.0\/24 · last scan/)).toBeInTheDocument();
    expect(screen.getByText(/on Home · saved/)).toBeInTheDocument();
    const routerRow = screen.getByText("router.lan").closest("tr")!;
    expect(within(routerRow).getByText("router · ASKEY COMPUTER CORP")).toBeInTheDocument();
  });

  it("prefers the name the user gave a device, then the announced one", async () => {
    mockApi({
      "/api/devices": [
        { ...devices[0], mdns_name: "SBE1V1K" },
        { ...devices[2], name: "Office printer", mdns_name: "HP LaserJet", device_type: "printer" },
      ],
    });
    render(<App />);
    expect(await screen.findByText("SBE1V1K")).toBeInTheDocument();
    const printerRow = screen.getByText("Office printer").closest("tr")!;
    expect(within(printerRow).getByText("printer · HP Inc.")).toBeInTheDocument();
    expect(screen.queryByText("HP LaserJet")).not.toBeInTheDocument();
  });

  it("marks devices that are not in the baseline", async () => {
    render(<App />);
    const phoneRow = (await screen.findByText("iphone.lan")).closest("tr")!;
    expect(within(phoneRow).getByText("new")).toBeInTheDocument();
    expect(within(phoneRow).getByText("private (randomized) MAC")).toBeInTheDocument();
  });

  it("highlights risky ports", async () => {
    render(<App />);
    const telnet = (await screen.findByText("telnet")).closest(".chip")!;
    expect(telnet).toHaveClass("risk-critical");
    expect(telnet).toHaveAttribute("title", "unencrypted login");
  });

  it("filters and searches devices", async () => {
    const user = userEvent.setup();
    render(<App />);
    await screen.findByText("router.lan");

    await user.click(screen.getByRole("button", { name: "Not in baseline" }));
    expect(screen.queryByText("router.lan")).not.toBeInTheDocument();
    expect(screen.getByText("iphone.lan")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "All" }));
    await user.type(screen.getByLabelText("Search devices"), "b4:e2");
    expect(screen.getByText("HP Inc.", { selector: ".device-name" })).toBeInTheDocument();
    expect(screen.queryByText("iphone.lan")).not.toBeInTheDocument();
  });

  it("shows the alert timeline with a severity filter", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("tab", { name: /Alerts/ }));

    expect(screen.getByText(/New open port 23/)).toBeInTheDocument();
    expect(screen.getByText(/New device on the network/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Critical" }));
    expect(screen.queryByText(/New device on the network/)).not.toBeInTheDocument();
  });

  it("expands a scan to show its devices", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("tab", { name: /Scan history/ }));
    expect(screen.getByText("192.168.1.0/24", { selector: "td" })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "#7" }));
    const list = await screen.findByRole("list");
    expect(within(list).getByText("router.lan")).toBeInTheDocument();
  });

  it("opens the tab named in the URL and remembers the chosen tab", async () => {
    window.location.hash = "#scans";
    const user = userEvent.setup();
    render(<App />);

    expect(await screen.findByRole("tab", { name: /Scan history/ })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    await user.click(screen.getByRole("tab", { name: /Alerts/ }));
    expect(window.location.hash).toBe("#alerts");
  });

  it("shows a vendor-only device's name once", async () => {
    mockApi({ "/api/devices": [{ ...devices[2], online: true }] });
    render(<App />);
    expect(await screen.findAllByText("HP Inc.")).toHaveLength(1);
  });

  it("explains what to do before the first scan", async () => {
    mockApi({ "/api/summary": { ...summary, latest_scan: null }, "/api/scans": [] });
    render(<App />);
    expect(await screen.findByText("No scans yet")).toBeInTheDocument();
  });

  it("shows an error when the API can't be reached", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("", { status: 500 })),
    );
    render(<App />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Is netguard serve running?");
  });

  it("keeps older scans visible when a new scan arrives", async () => {
    const user = userEvent.setup();
    const rows = Array.from({ length: 101 }, (_, i) => ({ ...scan, id: 101 - i }));
    vi.spyOn(api, "scans").mockImplementation(async (limit, before) =>
      rows.filter((row) => !before || row.id < before).slice(0, limit),
    );
    render(<App />);
    await user.click(await screen.findByRole("tab", { name: /Scan history/ }));
    await user.click(await screen.findByText("Load older"));
    expect(await screen.findByText("#1")).toBeInTheDocument();
    rows.unshift({ ...scan, id: 102 });
    await user.click(screen.getByText("Refresh"));
    expect(await screen.findByText("#102")).toBeInTheDocument();
    expect(screen.getByText("#1")).toBeInTheDocument();
  });

  it("requires login for actions and clears data on logout", async () => {
    const user = userEvent.setup();
    const base = fetch;
    const handler = async (path: string, options: RequestInit) => {
      if (path === "/api/login") return Response.json({ token: "test-session" });
      if (new Headers(options.headers).get("Authorization") !== "Bearer test-session")
        return new Response("", { status: 401 });
      if (options.method === "POST") return Response.json({});
      return base(path, options);
    };
    vi.stubGlobal("fetch", handler);
    render(<App />);
    await user.type(await screen.findByLabelText("Dashboard password"), "example-password");
    await user.click(screen.getByText("Log in"));
    const row = (await screen.findByText("iphone.lan")).closest("tr")!;
    vi.spyOn(window, "prompt").mockReturnValue("Phone");
    await user.click(within(row).getByText("Rename"));
    expect(await screen.findByText("Device renamed.")).toBeInTheDocument();
    vi.spyOn(window, "confirm").mockReturnValue(true);
    await user.click(within(row).getByText("Trust this device"));
    expect(await screen.findByText("Device added to baseline.")).toBeInTheDocument();
    expect(window.confirm).toHaveBeenCalledWith(expect.stringContaining("Home"));
    await user.click(screen.getByText("Log out"));
    expect(await screen.findByText("Log in")).toBeInTheDocument();
    expect(screen.queryByText("iphone.lan")).toBeNull();
  });
});
