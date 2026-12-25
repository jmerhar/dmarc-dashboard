import { afterEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_PERIOD, choosePeriod, chosenPeriod } from "./period";

afterEach(() => {
  localStorage.clear();
  vi.restoreAllMocks();
});

describe("period", () => {
  it("remembers the period chosen, and ignores anything not on offer", () => {
    expect(chosenPeriod()).toBe(DEFAULT_PERIOD);
    choosePeriod(90);
    expect(chosenPeriod()).toBe(90);
    localStorage.setItem("dmarc-dashboard:days", "13");
    expect(chosenPeriod()).toBe(DEFAULT_PERIOD);
  });

  it("works on when storage refuses", () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("denied");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("denied");
    });
    expect(() => choosePeriod(7)).not.toThrow();
    expect(chosenPeriod()).toBe(DEFAULT_PERIOD);
  });
});
