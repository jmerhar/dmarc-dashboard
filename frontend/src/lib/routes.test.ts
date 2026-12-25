import { describe, expect, it } from "vitest";
import { parseRoute, routeHref } from "./routes";

describe("routes", () => {
  it("reads the page from the hash, and shows the overview for anything unknown", () => {
    expect(parseRoute("#/settings")).toEqual({ page: "settings" });
    expect(parseRoute("#/account")).toEqual({ page: "account" });
    expect(parseRoute("#/settings/extra")).toEqual({ page: "settings" });
    for (const hash of ["", "#", "#/", "#/nowhere"]) expect(parseRoute(hash)).toEqual({ page: "overview" });
  });

  it("writes each route's address, which reads back as the same route", () => {
    for (const page of ["overview", "settings", "account"] as const) {
      expect(parseRoute(routeHref({ page }))).toEqual({ page });
    }
    expect(routeHref({ page: "overview" })).toBe("#/");
  });
});
