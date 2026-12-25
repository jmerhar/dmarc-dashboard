<script lang="ts">
  import { LoginForm, PasskeyOffer } from "@jmerhar/jigkit/auth/svelte";
  import { AppNav, type NavSwitch } from "@jmerhar/jigkit/nav/svelte";
  import { browserAuthenticator, type Authenticator } from "@jmerhar/jigkit/passkeys";
  import Bell from "@lucide/svelte/icons/bell";
  import CircleUser from "@lucide/svelte/icons/circle-user";
  import Ellipsis from "@lucide/svelte/icons/ellipsis";
  import FileText from "@lucide/svelte/icons/file-text";
  import Inbox from "@lucide/svelte/icons/inbox";
  import LayoutDashboard from "@lucide/svelte/icons/layout-dashboard";
  import LogOut from "@lucide/svelte/icons/log-out";
  import Monitor from "@lucide/svelte/icons/monitor";
  import Moon from "@lucide/svelte/icons/moon";
  import SettingsIcon from "@lucide/svelte/icons/settings";
  import Sun from "@lucide/svelte/icons/sun";
  import User from "@lucide/svelte/icons/user";
  import { onMount, tick } from "svelte";
  import { Api, ApiError, type Me } from "./lib/api";
  import { errorMessage } from "./lib/errors";
  import { memory } from "./lib/passkeys";
  import { preferences } from "./lib/preferences.svelte";
  import { live } from "./lib/live";
  import { pageKey, parseRoute, routeHref, routeTitle, section, type Route } from "./lib/routes";
  import { chooseTheme, type Theme } from "./lib/theme";
  import Account from "./pages/Account.svelte";
  import Alerts from "./pages/Alerts.svelte";
  import Domain from "./pages/Domain.svelte";
  import Fetcher from "./pages/Fetcher.svelte";
  import Overview from "./pages/Overview.svelte";
  import Report from "./pages/Report.svelte";
  import Reports from "./pages/Reports.svelte";
  import Settings from "./pages/Settings.svelte";
  import Setup from "./pages/Setup.svelte";

  let { api = new Api(), authenticator = browserAuthenticator }: { api?: Api; authenticator?: Authenticator } =
    $props();

  /** What the app is showing. */
  let stage = $state<"loading" | "setup" | "login" | "ready" | "error">("loading");
  /** The page shown, from the address's hash. */
  let route = $state<Route>(parseRoute(location.hash));
  let me = $state<Me | null>(null);
  let problem = $state("");
  let offerPasskey = $state(false);
  /** Open alerts, for the navigation's badge; nothing until known. */
  let openAlerts = $state(0);
  /** Why the login form is showing, when it is not the first visit: the session ended. */
  let notice = $state("");

  /** Back to the login form when any request finds the session gone; the pages stop polling as they close. */
  function sessionEnded(): void {
    if (stage !== "ready") return;
    me = null;
    offerPasskey = false;
    notice = "Your session ended; log in again.";
    stage = "login";
  }

  /** Count the open alerts for the badge; a failure leaves the badge as it was. */
  async function countAlerts(): Promise<void> {
    const counts = await api.alertCounts().catch(() => null);
    if (typeof counts?.open === "number") openAlerts = counts.open;
  }

  const loggedIn = $derived(stage === "ready" && me !== null);

  // While logged in, the badge follows the alerts as the pages do their data.
  $effect(() => {
    if (loggedIn) return live(countAlerts);
  });

  async function start(): Promise<void> {
    try {
      if ((await api.setupState()).required) {
        stage = "setup";
        return;
      }
      me = await api.me();
      stage = "ready";
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) stage = "login";
      else {
        problem = errorMessage(failure);
        stage = "error";
      }
    }
  }

  /** Leave the setup wizard for the overview. */
  function finishSetup(): void {
    location.hash = routeHref({ page: "overview" });
    route = { page: "overview" };
    stage = "ready";
  }

  /** The navigation entry the page shown belongs under. */
  const current = $derived(section(route));

  const switches = $derived<NavSwitch[]>([
    {
      label: "Theme",
      value: preferences.theme,
      options: [
        { value: "auto", label: "As the device", icon: Monitor },
        { value: "light", label: "Light", icon: Sun },
        { value: "dark", label: "Dark", icon: Moon },
      ],
      onchange: (value) => {
        preferences.theme = value as Theme;
        chooseTheme(preferences.theme);
      },
    },
  ]);

  async function logOut(): Promise<void> {
    await api.logOut().catch(() => undefined);
    me = null;
    offerPasskey = false;
    notice = "";
    stage = "login";
  }

  /** The document's title: the page shown, then the application. */
  const title = $derived(
    `${stage === "login" ? "Log in" : stage === "setup" ? "Set up" : routeTitle(route)} · DMARC Dashboard`,
  );
  $effect(() => {
    document.title = title;
  });

  onMount(() => {
    // Moving to another page puts the focus on its heading, as loading a page would; the reports'
    // filters change what the page shows without leaving it, so the focus stays on the filter.
    const follow = async () => {
      const before = pageKey(route);
      route = parseRoute(location.hash);
      if (pageKey(route) === before) return;
      await tick();
      document.querySelector<HTMLElement>("main h1")?.focus();
    };
    addEventListener("hashchange", follow);
    api.onSessionEnded = sessionEnded;
    void start();
    return () => {
      removeEventListener("hashchange", follow);
      api.onSessionEnded = undefined;
    };
  });
</script>

{#if stage === "loading"}
  <p class="muted centre">Loading…</p>
{:else if stage === "error"}
  <p role="alert" class="centre">The app could not start: {problem}</p>
{:else if stage === "setup"}
  <Setup {api} onAccount={(account) => (me = account)} onDone={finishSetup} />
{:else if stage === "login"}
  {#if notice}<p class="alert warn session-ended" role="status">{notice}</p>{/if}
  <LoginForm
    title="DMARC Dashboard"
    labels={{
      heading: "Log in",
      login: "Username",
      password: "Password",
      submit: "Log in",
      submitting: "Logging in…",
      passkey: "Log in with a passkey",
      orPassword: "or with your password",
    }}
    logIn={async (login, password) => {
      me = await api.logIn(login, password);
    }}
    passkeys={{
      options: () => api.passkeyLoginOptions(),
      logIn: async (answer) => {
        me = await api.passkeyLogIn(answer);
      },
    }}
    {memory}
    {authenticator}
    {errorMessage}
    onDone={(outcome) => {
      offerPasskey = outcome.offerPasskey;
      notice = "";
      stage = "ready";
    }}
  />
{:else if me}
  <AppNav
    brand="DMARC Dashboard"
    home={routeHref({ page: "overview" })}
    pages={[
      { label: "Overview", href: routeHref({ page: "overview" }), icon: LayoutDashboard, current: current === "overview" },
      { label: "Reports", href: routeHref({ page: "reports" }), icon: FileText, current: current === "reports" },
      {
        label: "Alerts",
        href: routeHref({ page: "alerts" }),
        icon: Bell,
        current: current === "alerts",
        badge: openAlerts > 0 ? openAlerts : undefined,
      },
      { label: "Fetcher", href: routeHref({ page: "fetcher" }), icon: Inbox, current: current === "fetcher" },
      { label: "Settings", href: routeHref({ page: "settings" }), icon: SettingsIcon, current: current === "settings" },
    ]}
    account={{
      name: me.name,
      icon: CircleUser,
      items: [{ label: "Account", href: routeHref({ page: "account" }), icon: User, current: current === "account" }],
      switches,
      logOut: { label: "Log out", icon: LogOut, onclick: () => void logOut() },
    }}
    labels={{ nav: "Main navigation", more: "More", moreIcon: Ellipsis }}
  />
  <main>
    <PasskeyOffer
      bind:open={offerPasskey}
      labels={{
        offer: "Log in with this device's fingerprint, face or screen lock next time?",
        done: "Done: next time, log in with your passkey.",
        accept: "Set it up",
        later: "Not now",
        close: "Close",
      }}
      registration={{ options: () => api.passkeyOptions(), add: (label, credential) => api.addPasskey(label, credential) }}
      {memory}
      {authenticator}
      {errorMessage}
    />
    {#key pageKey(route)}
      {#if route.page === "settings"}
        <Settings {api} />
      {:else if route.page === "account"}
        <Account {api} {authenticator} bind:me />
      {:else if route.page === "domain"}
        <Domain {api} name={route.name} />
      {:else if route.page === "reports"}
        <Reports {api} domain={route.domain} reporter={route.reporter} page={route.number} />
      {:else if route.page === "report"}
        <Report {api} id={route.id} />
      {:else if route.page === "alerts"}
        <Alerts {api} onChanged={() => void countAlerts()} />
      {:else if route.page === "fetcher"}
        <Fetcher {api} />
      {:else}
        <Overview {api} />
      {/if}
    {/key}
  </main>
{/if}
