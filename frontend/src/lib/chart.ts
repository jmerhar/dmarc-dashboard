/**
 * The arithmetic behind the daily charts, kept apart from their markup so it can be tested on its
 * own: grouping days into columns, a round top for the value axis, and the column's outline.
 */

import type { DayPoint } from "./api";

/** One column: a day, or a run of days when there are too many to draw one each. */
export interface Bucket {
  first: string;
  last: string;
  messages: number;
  aligned_pass: number;
  fail: number;
  quarantine: number;
  reject: number;
}

/**
 * `days` as at most `most` columns: one per day when they fit, otherwise runs of equal length
 * (the last one shorter), so a year still draws columns wide enough to see and to point at.
 */
export function bucketDays(days: readonly DayPoint[], most: number): Bucket[] {
  const size = Math.max(1, Math.ceil(days.length / Math.max(1, most)));
  const buckets: Bucket[] = [];
  for (let start = 0; start < days.length; start += size) {
    const run = days.slice(start, start + size);
    buckets.push({
      first: run[0]!.day,
      last: run[run.length - 1]!.day,
      messages: sum(run, "messages"),
      aligned_pass: sum(run, "aligned_pass"),
      fail: sum(run, "fail"),
      quarantine: sum(run, "quarantine"),
      reject: sum(run, "reject"),
    });
  }
  return buckets;
}

function sum(days: readonly DayPoint[], field: "messages" | "aligned_pass" | "fail" | "quarantine" | "reject"): number {
  return days.reduce((total, point) => total + point[field], 0);
}

/**
 * A round number at or above `value` for the top of the value axis: 1, 2, 2.5 or 5 times a power
 * of ten, so that its half and quarter are round too. At least 1, so an empty chart has a scale.
 */
export function niceMax(value: number): number {
  if (value <= 1) return 1;
  const power = 10 ** Math.floor(Math.log10(value));
  return [1, 2, 2.5, 5].map((step) => step * power).find((top) => top >= value) ?? 10 * power;
}

/** An axis tick: in full below ten thousand, compact above ("12K", "1.5M"). */
export function tick(value: number): string {
  if (value < 10_000) return value.toLocaleString("en-GB");
  if (value < 1_000_000) return `${trim(value / 1000)}K`;
  return `${trim(value / 1_000_000)}M`;
}

const trim = (value: number) => String(Math.round(value * 10) / 10);

/**
 * The outline of a column from the baseline at `bottom` up `height` pixels: square at the
 * baseline, its top corners rounded by up to `radius` (less on a column too short or narrow for
 * it). Nothing for a column without height.
 */
export function column(x: number, bottom: number, width: number, height: number, radius = 4): string {
  if (height <= 0) return "";
  const r = Math.min(radius, width / 2, height);
  const top = bottom - height;
  return (
    `M${x},${bottom}V${top + r}` +
    `Q${x},${top} ${x + r},${top}` +
    `H${x + width - r}` +
    `Q${x + width},${top} ${x + width},${top + r}` +
    `V${bottom}Z`
  );
}
