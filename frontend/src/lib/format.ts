/**
 * Dates and moments as people read them: British English, so the day comes before the month and
 * the clock has 24 hours, whatever the browser's own language.
 */

import { day as formatDay, moment as formatMoment } from "@jmerhar/jigkit/format";

/** The locale every date is written in. */
export const LOCALE = "en-GB";

/** A moment in the reader's own time zone: "18 Oct 2026, 14:05". */
export const moment = (iso: string): string => formatMoment(iso, LOCALE);

/** An ISO date (YYYY-MM-DD) as people read it: "18 Oct 2026". */
export const day = (iso: string): string => formatDay(iso, LOCALE);
