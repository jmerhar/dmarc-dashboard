/**
 * Dates and moments as people read them: British English, so the day comes before the month and
 * the clock has 24 hours, whatever the browser's own language.
 */

import { calendarDate, day as formatDay, moment as formatMoment } from "@jmerhar/jigkit/format";

/** The locale every date is written in. */
export const LOCALE = "en-GB";

/** A moment in the reader's own time zone: "18 Oct 2026, 14:05". */
export const moment = (iso: string): string => formatMoment(iso, LOCALE);

/** An ISO date (YYYY-MM-DD) as people read it: "18 Oct 2026". */
export const day = (iso: string): string => formatDay(iso, LOCALE);

/** The day of a moment in the reader's own time zone: "18 Oct 2026". */
export const dayOf = (iso: string): string => day(calendarDate(new Date(iso)));

const counts = new Intl.NumberFormat(LOCALE);
const shares = new Intl.NumberFormat(LOCALE, { style: "percent", minimumFractionDigits: 1, maximumFractionDigits: 1 });

/** A whole number with thousands separators: "12,840". */
export const count = (value: number): string => counts.format(value);

/** A fraction (0 to 1) as a percentage to one decimal, "97.3%"; a dash without one. */
export const rate = (value: number | null | undefined): string =>
  value === null || value === undefined ? "–" : shares.format(value);

/** A count with its noun, singular for one: "1 message", "12,840 messages". */
export const counted = (value: number, singular: string, plural = `${singular}s`): string =>
  `${count(value)} ${value === 1 ? singular : plural}`;

let regions: Intl.DisplayNames | undefined;

/** A country's ISO code as its English name, "Netherlands"; the code where none is known. */
export function country(code: string | null): string {
  if (!code) return "Unknown";
  try {
    regions ??= new Intl.DisplayNames([LOCALE], { type: "region" });
    return regions.of(code.toUpperCase()) ?? code;
  } catch {
    return code;
  }
}

/** An autonomous system with its name, "AS64500 Example Transit"; "Unknown" without a number. */
export function network(asn: number | null | undefined, org: string | null | undefined): string {
  if (asn === null || asn === undefined) return "Unknown";
  return org ? `AS${asn} ${org}` : `AS${asn}`;
}

const shortDays = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "short", timeZone: "UTC" });

/** An ISO date without its year, for a chart's axis: "6 Jul". */
export const shortDay = (iso: string): string => shortDays.format(new Date(`${iso}T00:00:00Z`));

/** A run of days, "6 Jul 2026" for one and "6 Jul 2026 – 12 Jul 2026" for more. */
export const dayRange = (first: string, last: string): string => (first === last ? day(first) : `${day(first)} – ${day(last)}`);
