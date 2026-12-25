/**
 * The pages, addressed by the URL's hash: `#/` is the overview, `#/domains/<name>` one domain,
 * `#/reports` the reports (`?domain=` filters them), `#/reports/<id>` one report, and
 * `#/alerts`, `#/fetcher`, `#/settings` and `#/account` the pages of those names. An unknown
 * address shows the overview.
 *
 * A route is a tagged object rather than a string so that a page with a parameter can carry it:
 * add a variant to {@link Route}, a case to {@link parseRoute} and one to {@link routeHref}.
 */

export type Route =
  | { page: "overview" }
  | { page: "domain"; name: string }
  | { page: "reports"; domain?: string }
  | { page: "report"; id: number }
  | { page: "alerts" }
  | { page: "fetcher" }
  | { page: "settings" }
  | { page: "account" };

/** A path segment as the address carries it, or the raw text when it is not valid encoding. */
function decoded(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

/** The route an address's hash names, such as `#/settings` or `#/domains/example.com`. */
export function parseRoute(hash: string): Route {
  const [path = "", search = ""] = hash.replace(/^#\/?/, "").split("?");
  const [first = "", second = ""] = path.split("/");
  switch (first) {
    case "domains":
      return second ? { page: "domain", name: decoded(second) } : { page: "overview" };
    case "reports": {
      const id = Number(second);
      if (second && Number.isInteger(id) && id > 0) return { page: "report", id };
      const domain = new URLSearchParams(search).get("domain");
      return domain ? { page: "reports", domain } : { page: "reports" };
    }
    case "alerts":
    case "fetcher":
    case "settings":
    case "account":
      return { page: first };
    default:
      return { page: "overview" };
  }
}

/** The hash that addresses `route`, for a link's href. */
export function routeHref(route: Route): string {
  switch (route.page) {
    case "overview":
      return "#/";
    case "domain":
      return `#/domains/${encodeURIComponent(route.name)}`;
    case "reports":
      return route.domain ? `#/reports?${new URLSearchParams({ domain: route.domain })}` : "#/reports";
    case "report":
      return `#/reports/${route.id}`;
    default:
      return `#/${route.page}`;
  }
}

/** The main navigation's entry a route belongs under: a domain is part of the overview. */
export function section(route: Route): "overview" | "reports" | "alerts" | "fetcher" | "settings" | "account" {
  switch (route.page) {
    case "domain":
      return "overview";
    case "report":
      return "reports";
    default:
      return route.page;
  }
}
