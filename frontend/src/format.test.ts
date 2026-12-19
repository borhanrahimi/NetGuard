import { describe, expect, it } from "vitest";
import { dayLabel, deviceName, ipToNumber, timeAgo } from "./format";

describe("timeAgo", () => {
  const now = Date.parse("2026-12-16T12:00:00Z");

  it.each([
    ["2026-12-16T11:59:30Z", "just now"],
    ["2026-12-16T11:45:00Z", "15 min ago"],
    ["2026-12-16T09:00:00Z", "3 h ago"],
    ["2026-12-13T12:00:00Z", "3 d ago"],
    ["2026-12-16T12:05:00Z", "just now"], // a clock slightly ahead never goes negative
  ])("%s -> %s", (iso, expected) => {
    expect(timeAgo(iso, now)).toBe(expected);
  });
});

describe("dayLabel", () => {
  const now = new Date(2026, 11, 16, 9, 0); // local time

  it("names today and yesterday", () => {
    expect(dayLabel(new Date(2026, 11, 16, 0, 5).toISOString(), now)).toBe("Today");
    expect(dayLabel(new Date(2026, 11, 15, 23, 55).toISOString(), now)).toBe("Yesterday");
  });

  it("uses the date for older days", () => {
    expect(dayLabel(new Date(2026, 11, 10, 12, 0).toISOString(), now)).toMatch(/10/);
  });
});

describe("ipToNumber", () => {
  it("sorts numerically, not as text", () => {
    const ips = ["192.168.1.10", "192.168.1.9", "10.0.0.1"];
    expect([...ips].sort((a, b) => ipToNumber(a) - ipToNumber(b))).toEqual([
      "10.0.0.1",
      "192.168.1.9",
      "192.168.1.10",
    ]);
  });
});

describe("deviceName", () => {
  it("prefers hostname, then a real vendor", () => {
    expect(deviceName({ hostname: "printer.lan", vendor: "HP Inc." })).toBe("printer.lan");
    expect(deviceName({ hostname: null, vendor: "HP Inc." })).toBe("HP Inc.");
    expect(deviceName({ hostname: null, vendor: "(randomized MAC)" })).toBe("Unknown device");
    expect(
      deviceName({ name: "Office printer", mdns_name: "HP", hostname: "hp.lan", vendor: null }),
    ).toBe("Office printer");
    expect(deviceName({ name: null, mdns_name: "HP", hostname: "hp.lan", vendor: null })).toBe(
      "HP",
    );
  });
});
