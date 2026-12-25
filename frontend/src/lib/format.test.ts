import { describe, expect, it } from "vitest";
import { day, moment } from "./format";

describe("format", () => {
  it("writes the day before the month, whatever the browser's language", () => {
    expect(day("2026-07-06")).toBe("6 Jul 2026");
    expect(moment("2026-07-06T12:05:00Z")).toMatch(/^[67] Jul 2026, \d\d:05$/);
  });
});
