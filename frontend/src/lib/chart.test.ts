import { describe, expect, it } from "vitest";
import { dayPoints } from "../testing";
import { bucketDays, column, niceMax, tick } from "./chart";

describe("chart", () => {
  it("draws a column a day while they fit, and groups runs of days when they do not", () => {
    const days = dayPoints(10, 10, 2);
    expect(bucketDays(days, 20)).toHaveLength(10);
    const grouped = bucketDays(days, 4);
    expect(grouped).toHaveLength(4);
    expect(grouped[0]).toEqual({ first: "2026-07-01", last: "2026-07-03", messages: 30, aligned_pass: 24, fail: 6, quarantine: 3, reject: 0 });
    expect(grouped[3]).toMatchObject({ first: "2026-07-10", last: "2026-07-10", messages: 10 });
    expect(bucketDays(days, 0)).toHaveLength(1);
    expect(bucketDays([], 10)).toEqual([]);
  });

  it("rounds the axis up to a number whose half is round too", () => {
    expect([0, 1, 2, 3, 7, 10, 11, 24, 26, 99, 101, 4999, 12840].map(niceMax)).toEqual([
      1, 1, 2, 5, 10, 10, 20, 25, 50, 100, 200, 5000, 20000,
    ]);
  });

  it("writes ticks in full under ten thousand, compactly above", () => {
    expect(tick(0)).toBe("0");
    expect(tick(2500)).toBe("2,500");
    expect(tick(12500)).toBe("12.5K");
    expect(tick(1_500_000)).toBe("1.5M");
  });

  it("rounds a column's top corners and keeps its foot square", () => {
    expect(column(0, 100, 10, 50)).toBe("M0,100V54Q0,50 4,50H6Q10,50 10,54V100Z");
    expect(column(0, 100, 10, 50, 0)).toBe("M0,100V50Q0,50 0,50H10Q10,50 10,50V100Z");
    expect(column(0, 100, 4, 1)).toBe("M0,100V100Q0,99 1,99H3Q4,99 4,100V100Z");
    expect(column(0, 100, 10, 0)).toBe("");
  });
});
