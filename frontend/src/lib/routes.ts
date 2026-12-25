/**
 * The pages, addressed by the URL's hash: `#/` is the overview, `#/settings` and `#/account` the
 * pages of those names. An unknown address shows the overview.
 *
 * A route is a tagged object rather than a string so that a page with a parameter (a domain's
 * page, say) can carry it: add a variant to {@link Route}, a case to {@link parseRoute} and one to
 * {@link routeHref}.
 */

export type Route = { page: "overview" } | { page: "settings" } | { page: "account" };

/** The route an address's hash names, such as `#/settings`. */
export function parseRoute(hash: string): Route {
  const [first = ""] = hash.replace(/^#\/?/, "").split("/");
  switch (first) {
    case "settings":
      return { page: "settings" };
    case "account":
      return { page: "account" };
    default:
      return { page: "overview" };
  }
}

/** The hash that addresses `route`, for a link's href. */
export function routeHref(route: Route): string {
  return route.page === "overview" ? "#/" : `#/${route.page}`;
}
