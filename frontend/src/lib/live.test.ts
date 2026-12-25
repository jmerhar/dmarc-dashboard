import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { REFRESH_MS, live } from "./live";

let visibility: DocumentVisibilityState = "visible";

function show(state: DocumentVisibilityState): void {
  visibility = state;
  document.dispatchEvent(new Event("visibilitychange"));
}

beforeEach(() => {
  vi.useFakeTimers();
  visibility = "visible";
  vi.spyOn(document, "visibilityState", "get").mockImplementation(() => visibility);
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("live", () => {
  it("loads at once and every minute while visible, and stops when told", async () => {
    const load = vi.fn(async () => undefined);
    const stop = live(load);
    expect(load).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(load).toHaveBeenCalledTimes(2);
    stop();
    await vi.advanceTimersByTimeAsync(REFRESH_MS * 3);
    show("hidden");
    show("visible");
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("stops while the tab is hidden, and loads at once when it is shown again", async () => {
    const load = vi.fn(async () => undefined);
    const stop = live(load);
    await vi.advanceTimersByTimeAsync(0);
    show("hidden");
    await vi.advanceTimersByTimeAsync(REFRESH_MS * 3);
    expect(load).toHaveBeenCalledTimes(1);
    show("visible");
    expect(load).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(load).toHaveBeenCalledTimes(3);
    stop();
  });

  it("does not start the clock in a hidden tab", async () => {
    visibility = "hidden";
    const load = vi.fn(async () => undefined);
    const stop = live(load);
    await vi.advanceTimersByTimeAsync(REFRESH_MS * 2);
    expect(load).toHaveBeenCalledTimes(1);
    stop();
  });

  it("never overlaps a slow load, and carries on after a failed one", async () => {
    let finish: () => void = () => undefined;
    const load = vi
      .fn<() => Promise<unknown>>()
      .mockImplementationOnce(() => new Promise<void>((resolve) => (finish = resolve)))
      .mockRejectedValueOnce(new Error("boom"))
      .mockResolvedValue(undefined);
    const stop = live(load);
    await vi.advanceTimersByTimeAsync(REFRESH_MS * 2);
    expect(load).toHaveBeenCalledTimes(1);
    finish();
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(load).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(load).toHaveBeenCalledTimes(3);
    stop();
  });
});
