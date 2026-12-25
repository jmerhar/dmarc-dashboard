/**
 * Keeping a page's figures fresh: load at once, then again every minute while the tab is visible.
 * A hidden tab stops asking; showing it again loads at once and starts the clock over. A load
 * still running when the next is due is not overlapped: that turn is skipped. A load shows its own
 * failures; one that throws is simply tried again at the next turn.
 */

/** How often a visible page reloads its data. */
export const REFRESH_MS = 60_000;

/**
 * Run `load` now and then every {@link REFRESH_MS} while the document is visible. Returns the
 * function that stops it, for a component's teardown.
 */
export function live(load: () => Promise<unknown>, every = REFRESH_MS): () => void {
  let timer: ReturnType<typeof setInterval> | undefined;
  let running = false;

  const run = async () => {
    if (running) return;
    running = true;
    await load().catch(() => undefined);
    running = false;
  };
  const start = () => {
    timer ??= setInterval(() => void run(), every);
  };
  const stop = () => {
    clearInterval(timer);
    timer = undefined;
  };
  const follow = () => {
    if (document.visibilityState === "visible") {
      void run();
      start();
    } else stop();
  };

  void run();
  if (document.visibilityState === "visible") start();
  document.addEventListener("visibilitychange", follow);
  return () => {
    stop();
    document.removeEventListener("visibilitychange", follow);
  };
}
