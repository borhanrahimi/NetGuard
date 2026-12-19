// Types mirror the response models in src/netguard/api.py.

export type Severity = "info" | "warning" | "critical";

export interface Port {
  port: number;
  service: string | null;
  risk: Severity | null;
  risk_reason: string | null;
}

export interface Device {
  mac: string;
  ip: string;
  name: string | null; // the name the user gave it
  mdns_name: string | null; // the name it announces over mDNS / Bonjour
  hostname: string | null;
  vendor: string | null;
  device_type: string | null; // e.g. "printer", "router"
  first_seen: string;
  last_seen: string;
  online: boolean;
  in_baseline: boolean;
  open_ports: Port[] | null;
}

export interface Scan {
  id: number;
  network: string;
  started_at: string;
  finished_at: string;
  device_count: number;
  checked_ports: number[] | null;
  alert_count: number;
  network_id: number | null;
}

export interface Alert {
  id: number;
  scan_id: number;
  created_at: string;
  severity: Severity;
  kind: string;
  message: string;
  ip: string;
  mac: string | null;
  port: number | null;
}

export interface ScanHost {
  ip: string;
  mac: string | null;
  name: string | null;
  hostname: string | null;
  vendor: string | null;
  open_ports: Port[];
}

export interface ScanDetail extends Scan {
  hosts: ScanHost[];
  alerts: Alert[];
}

export interface Network {
  id: number;
  name: string;
  cidr: string;
  gateway_mac: string | null;
  created_at: string;
  baseline_devices: number;
}

export interface Summary {
  version: string;
  latest_scan: Scan | null;
  network: Network | null; // the latest scan's network, if it has a baseline
  known_devices: number;
  online_devices: number;
  baseline_devices: number;
  baseline_saved_at: string | null;
  open_ports: number;
  latest_alerts: Record<Severity, number>;
}

let token = "";
let locked = false;
const listeners = new Set<() => void>();
function setSession(value: string) {
  token = value;
  locked = !token;
  listeners.forEach((listener) => listener());
}
export const auth = {
  subscribe(listener: () => void) {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  },
  status: () => (locked ? "locked" : token ? "signedIn" : "reader"),
  async login(password: string) {
    const result = await request<{ token: string }>("/api/login", { password });
    setSession(result.token);
  },
  async logout() {
    await request("/api/logout", {});
    setSession("");
  },
};

export async function request<T>(path: string, body?: object): Promise<T> {
  const current = token;
  const response = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: {
      ...(current ? { Authorization: "Bearer " + current } : {}),
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (response.status === 401 && current === token) setSession("");
  if (!response.ok)
    throw new Error(
      response.status === 409
        ? "Selection changed. Refresh and try again."
        : "Request failed (" + response.status + ")",
    );
  return response.json();
}

export const api = {
  summary: () => request<Summary>("/api/summary"),
  devices: () => request<Device[]>("/api/devices"),
  alerts: (limit = 200, after?: number) =>
    request<Alert[]>(`/api/alerts?limit=${limit}` + (after ? "&after=" + after : "")),
  scans: (limit = 100, before?: number) =>
    request<Scan[]>(`/api/scans?limit=${limit}` + (before ? "&before=" + before : "")),
  scan: (id: number) => request<ScanDetail>(`/api/scans/${id}`),
};
