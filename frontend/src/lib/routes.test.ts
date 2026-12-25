import { describe, expect, it } from "vitest";
import { parseRoute, routeHref, section, type Route } from "./routes";

describe("routes", () => {
  it("reads the page from the hash, and shows the overview for anything unknown", () => {
    expect(parseRoute("#/settings")).toEqual({ page: "settings" });
    expect(parseRoute("#/account")).toEqual({ page: "account" });
    expect(parseRoute("#/alerts")).toEqual({ page: "alerts" });
    expect(parseRoute("#/fetcher")).toEqual({ page: "fetcher" });
    expect(parseRoute("#/settings/extra")).toEqual({ page: "settings" });
    for (const hash of ["", "#", "#/", "#/nowhere", "#/domains", "#/domains/"]) expect(parseRoute(hash)).toEqual({ page: "overview" });
  });

  it("carries a domain's name, a report's number and the reports' domain filter", () => {
    expect(parseRoute("#/domains/example.com")).toEqual({ page: "domain", name: "example.com" });
    expect(parseRoute("#/domains/b%C3%BCcher.de")).toEqual({ page: "domain", name: "bücher.de" });
    expect(parseRoute("#/domains/%E0%A4%A")).toEqual({ page: "domain", name: "%E0%A4%A" });
    expect(parseRoute("#/reports/12")).toEqual({ page: "report", id: 12 });
    expect(parseRoute("#/reports")).toEqual({ page: "reports" });
    expect(parseRoute("#/reports/x")).toEqual({ page: "reports" });
    expect(parseRoute("#/reports/0")).toEqual({ page: "reports" });
    expect(parseRoute("#/reports?domain=example.com")).toEqual({ page: "reports", domain: "example.com" });
  });

  it("writes each route's address, which reads back as the same route", () => {
    const routes: Route[] = [
      { page: "overview" },
      { page: "settings" },
      { page: "account" },
      { page: "alerts" },
      { page: "fetcher" },
      { page: "reports" },
      { page: "reports", domain: "example.com" },
      { page: "report", id: 3 },
      { page: "domain", name: "bücher.de" },
    ];
    for (const route of routes) expect(parseRoute(routeHref(route))).toEqual(route);
    expect(routeHref({ page: "overview" })).toBe("#/");
    expect(routeHref({ page: "domain", name: "example.com" })).toBe("#/domains/example.com");
  });

  it("puts a domain under the overview and a report under the reports", () => {
    expect(section({ page: "domain", name: "x" })).toBe("overview");
    expect(section({ page: "report", id: 1 })).toBe("reports");
    expect(section({ page: "alerts" })).toBe("alerts");
  });
});
