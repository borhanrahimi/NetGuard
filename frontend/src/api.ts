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
  hostname: string | null;
  vendor: string | null;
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
  hostname: string | null;
  vendor: string | null;
  open_ports: Port[];
}

export interface ScanDetail extends Scan {
  hosts: ScanHost[];
  alerts: Alert[];
}

export interface Summary {
  version: string;
  latest_scan: Scan | null;
  known_devices: number;
  online_devices: number;
  baseline_devices: number;
  baseline_saved_at: string | null;
  open_ports: number;
  latest_alerts: Record<Severity, number>;
}

async function get<T>(path: string): Promise<T> {
  const response = await fetch(path);
  if (!response.ok) {
    throw new Error(`${path} returned ${response.status}`);
  }
  return (await response.json()) as T;
}

export const api = {
  summary: () => get<Summary>("/api/summary"),
  devices: () => get<Device[]>("/api/devices"),
  alerts: (limit = 200) => get<Alert[]>(`/api/alerts?limit=${limit}`),
  scans: (limit = 100) => get<Scan[]>(`/api/scans?limit=${limit}`),
  scan: (id: number) => get<ScanDetail>(`/api/scans/${id}`),
};
