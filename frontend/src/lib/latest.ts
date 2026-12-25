/**
 * Telling the latest request from the ones it overtook. A page's data can come back out of order:
 * a refresh started before the period changed may answer after the new period's request, and an
 * answer to a request no longer wanted must change nothing, not its data, its error or whether it
 * shows as loading.
 */

/** A source of request tickets; only the newest ticket's answer is wanted. */
export interface Latest {
  /** A ticket for a request starting now, which outdates every earlier ticket. */
  next(): () => boolean;
}

/**
 * Tickets in order: `next()` returns a function that says whether that request is still the
 * latest one. Calling `next()` without sending a request outdates the ones in flight, such as
 * when a change made on the page is newer than any refresh already under way.
 */
export function latest(): Latest {
  let newest = 0;
  return {
    next() {
      const mine = ++newest;
      return () => mine === newest;
    },
  };
}
