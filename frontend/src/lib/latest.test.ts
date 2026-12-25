import { describe, expect, it } from "vitest";
import { latest } from "./latest";

describe("latest", () => {
  it("says only the newest ticket is current", () => {
    const requests = latest();
    const first = requests.next();
    expect(first()).toBe(true);
    const second = requests.next();
    expect(first()).toBe(false);
    expect(second()).toBe(true);
    requests.next();
    expect(second()).toBe(false);
  });

  it("keeps each source's tickets apart", () => {
    const one = latest();
    const other = latest();
    const ticket = one.next();
    other.next();
    expect(ticket()).toBe(true);
  });
});
