// Small display helpers. Timestamps from the API are ISO 8601 in UTC; they are
// shown in the browser's local time zone.

export function formatDateTime(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function formatTime(iso: string): string {
  return new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

export function timeAgo(iso: string, now: number = Date.now()): string {
  const seconds = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  return `${Math.floor(hours / 24)} d ago`;
}

function startOfDay(date: Date): number {
  return new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();
}

/** "Today", "Yesterday", or e.g. "Monday, Dec 14". */
export function dayLabel(iso: string, now: Date = new Date()): string {
  const days = Math.round((startOfDay(now) - startOfDay(new Date(iso))) / 86_400_000);
  if (days === 0) return "Today";
  if (days === 1) return "Yesterday";
  return new Date(iso).toLocaleDateString(undefined, {
    weekday: "long",
    month: "short",
    day: "numeric",
  });
}

/** Sort key so 192.168.1.10 comes after 192.168.1.9. */
export function ipToNumber(ip: string): number {
  return ip.split(".").reduce((total, part) => total * 256 + Number(part), 0);
}

export const RANDOMIZED_VENDOR = "(randomized MAC)";

interface Named {
  name?: string | null;
  mdns_name?: string | null;
  hostname: string | null;
  vendor: string | null;
}

/** The best name for a device: the user's own, the announced one, the hostname, the vendor. */
export function deviceName(device: Named): string {
  if (device.name) return device.name;
  if (device.mdns_name) return device.mdns_name;
  if (device.hostname) return device.hostname;
  if (device.vendor && device.vendor !== RANDOMIZED_VENDOR) return device.vendor;
  return "Unknown device";
}
