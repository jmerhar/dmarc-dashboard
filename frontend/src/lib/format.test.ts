import { describe, expect, it } from "vitest";
import { count, counted, country, day, dayOf, dayRange, moment, network, rate, reportDayOf, reportDays, shortDay, utcDay } from "./format";

describe("format", () => {
  it("writes the day before the month, whatever the browser's language", () => {
    expect(day("2026-07-06")).toBe("6 Jul 2026");
    expect(moment("2026-07-06T12:05:00Z")).toMatch(/^[67] Jul 2026, \d\d:05$/);
    expect(shortDay("2026-07-06")).toBe("6 Jul");
    expect(dayRange("2026-07-06", "2026-07-06")).toBe("6 Jul 2026");
    expect(dayRange("2026-07-06", "2026-07-12")).toBe("6–12 Jul 2026");
    expect(dayRange("2026-06-30", "2026-07-01")).toBe("30 Jun – 1 Jul 2026");
    expect(dayRange("2025-12-30", "2026-01-02")).toBe("30 Dec 2025 – 2 Jan 2026");
  });

  it("writes a report's period as the UTC days it covers, whatever the reader's time zone", () => {
    expect(reportDays("2026-07-06T00:00:00Z", "2026-07-07T00:00:00Z")).toBe("6 Jul 2026");
    expect(reportDays("2026-07-06T00:00:00Z", "2026-07-06T23:59:59Z")).toBe("6 Jul 2026");
    expect(reportDays("2026-07-06T00:00:00Z", "2026-07-08T00:00:00Z")).toBe("6–7 Jul 2026");
    expect(reportDays("2026-06-30T12:00:00Z", "2026-07-01T12:00:00Z")).toBe("30 Jun – 1 Jul 2026");
    expect(reportDays("2026-07-06T00:00:00Z", "2026-07-06T00:00:00Z")).toBe("6 Jul 2026");
    expect(reportDayOf("2026-07-07T00:00:00Z")).toBe("2026-07-06");
    expect(reportDayOf("2026-07-06T23:59:59Z")).toBe("2026-07-06");
    expect(utcDay("2026-07-06T23:30:00Z")).toBe("6 Jul 2026");
    expect(utcDay("2026-07-06T00:30:00+02:00")).toBe("5 Jul 2026");
  });

  it("writes numbers with thousands separators and shares to one decimal", () => {
    expect(count(12840)).toBe("12,840");
    expect(rate(0.97345)).toBe("97.3%");
    expect(rate(1)).toBe("100.0%");
    expect(rate(null)).toBe("–");
    expect(rate(undefined)).toBe("–");
    expect(counted(1, "message")).toBe("1 message");
    expect(counted(2500, "message")).toBe("2,500 messages");
    expect(counted(2, "reply", "replies")).toBe("2 replies");
  });

  it("gives a moment's day", () => {
    expect(dayOf("2026-12-03T12:00:00Z")).toBe("3 Dec 2026");
  });

  it("names a network by number and organisation, as far as either is known", () => {
    expect(network(64500, "Example Transit")).toBe("AS64500 Example Transit");
    expect(network(64500, null)).toBe("AS64500");
    expect(network(null, "Example Transit")).toBe("Unknown");
    expect(network(undefined, undefined)).toBe("Unknown");
  });

  it("names a country, falling back to its code or to unknown", () => {
    expect(country("nl")).toBe("Netherlands");
    expect(country(null)).toBe("Unknown");
    expect(country("not a code")).toBe("not a code");
  });
});
