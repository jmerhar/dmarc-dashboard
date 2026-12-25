/**
 * The period the dashboard covers, in whole days back from now, kept on this browser so the
 * overview and a domain's page open on the one last chosen.
 */

import { keepStored, readStored } from "@jmerhar/jigkit/storage";

/** The periods on offer, shortest first. */
export const PERIODS = [7, 30, 90, 365] as const;

/** The period before one is chosen. */
export const DEFAULT_PERIOD = 30;

const KEY = "dmarc-dashboard:days";

/** The period chosen on this browser, or the default when none is or storage refuses. */
export function chosenPeriod(): number {
  const days = Number(readStored(KEY));
  return (PERIODS as readonly number[]).includes(days) ? days : DEFAULT_PERIOD;
}

/** Keep `days` as this browser's period; storage refusing only means it is forgotten. */
export function choosePeriod(days: number): void {
  keepStored(KEY, String(days));
}
