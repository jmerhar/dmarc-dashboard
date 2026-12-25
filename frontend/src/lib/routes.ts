/**
 * The pages, addressed by the URL's hash: `#/` is the overview, `#/domains/<name>` one domain,
 * `#/reports` the reports (`?domain=` and `?reporter=` filter them, `?page=` pages through them),
 * `#/reports/<id>` one report, and
 * `#/alerts`, `#/fetcher`, `#/settings` and `#/account` the pages of those names. An unknown
 * address shows the overview.
 *
 * A route is a tagged object rather than a string so that a page with a parameter can carry it:
 * add a variant to {@link Route}, a case to {@link parseRoute} and one to {@link routeHref}.
 */

export type Route =
  | { page: "overview" }
  | { page: "domain"; name: string }
  | { page: "reports"; domain?: string; reporter?: string; number?: number }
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
      const query = new URLSearchParams(search);
      const domain = query.get("domain");
      const reporter = query.get("reporter");
      const number = Number(query.get("page"));
      return {
        page: "reports",
        ...(domain ? { domain } : {}),
        ...(reporter ? { reporter } : {}),
        ...(Number.isInteger(number) && number > 1 ? { number } : {}),
      };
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
    case "reports": {
      const query = new URLSearchParams();
      if (route.domain) query.set("domain", route.domain);
      if (route.reporter) query.set("reporter", route.reporter);
      if (route.number && route.number > 1) query.set("page", String(route.number));
      const search = query.toString();
      return search ? `#/reports?${search}` : "#/reports";
    }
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

/**
 * What tells one page from another: the address, except that the reports' filters and page are
 * one page whose content changes, not a page of their own.
 */
export function pageKey(route: Route): string {
  return route.page === "reports" ? routeHref({ page: "reports" }) : routeHref(route);
}

/** The page's name, for the document's title: "Settings", a domain's name, "Report 12". */
export function routeTitle(route: Route): string {
  switch (route.page) {
    case "domain":
      return route.name;
    case "report":
      return `Report ${route.id}`;
    default:
      return route.page.charAt(0).toUpperCase() + route.page.slice(1);
  }
}
