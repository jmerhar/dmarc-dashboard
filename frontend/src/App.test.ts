import { fireEvent, render, screen, waitFor, within } from "@testing-library/svelte";
import { afterEach, describe, expect, it } from "vitest";
import App from "./App.svelte";
import { ME, NO_MAILBOX, alert, alertCounts, domainData, fakeApi, fakeAuthenticator, fetcherData, overviewData, refuse, report, reportPage, settings } from "./testing";

afterEach(() => {
  localStorage.clear();
  location.hash = "";
});

/** Open the navigation's menu whose button starts with `name`. */
const openMenu = async (name: string) => fireEvent.click(await screen.findByRole("button", { name: new RegExp(`^${name}`) }));

async function fill(label: string | RegExp, value: string): Promise<void> {
  await fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

describe("starting", () => {
  it("runs the setup wizard on a new installation, and opens the overview once done", async () => {
    location.hash = "#/account";
    const { api, calls } = fakeApi({
      "GET /setup": { required: true },
      "POST /setup": ME,
      "GET /settings": settings({ mailbox: NO_MAILBOX }),
    });
    render(App, { api, authenticator: fakeAuthenticator() });

    await screen.findByRole("heading", { name: "Welcome" });
    await fill("Name", "Ana");
    await fill("Username", "ana");
    await fill(/^Password/, "correct horse battery");
    await fireEvent.submit((await screen.findByRole("button", { name: "Create the account" })).closest("form")!);
    await fireEvent.click(await screen.findByRole("button", { name: "Skip for now" }));
    await screen.findByRole("heading", { name: "Alerts" });
    await fireEvent.click(screen.getByRole("button", { name: "Skip for now" }));

    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
    expect(location.hash).toBe("#/");
    expect(screen.getByRole("button", { name: /^Ana/ })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "Set it up" })).toHaveAttribute("href", "#/settings");
    expect(calls.find((call) => call.path === "/setup" && call.method === "POST")!.body).toEqual({
      name: "Ana",
      login: "ana",
      password: "correct horse battery",
    });
  });

  it("logs in, and logs out again", async () => {
    const { api } = fakeApi({
      "GET /setup": { required: false },
      "GET /auth/me": refuse(401, "not_authenticated"),
      "POST /auth/login": ME,
      "GET /settings": settings(),
    });
    render(App, { api, authenticator: fakeAuthenticator() });

    await screen.findByRole("heading", { name: "Log in" });
    await fill("Username", "ana");
    await fill("Password", "correct horse battery");
    await fireEvent.submit(screen.getByRole("button", { name: "Log in" }).closest("form")!);
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();

    await openMenu("Ana");
    await fireEvent.click(screen.getByRole("button", { name: "Log out" }));
    expect(await screen.findByRole("heading", { name: "Log in" })).toBeInTheDocument();
  });

  it("offers a passkey after a password login on a device that can make one", async () => {
    const { api } = fakeApi({
      "GET /setup": { required: false },
      "GET /auth/me": refuse(401, "not_authenticated"),
      "POST /auth/login": ME,
      "GET /settings": settings(),
    });
    render(App, { api, authenticator: fakeAuthenticator({ builtIn: async () => true }) });

    await screen.findByRole("heading", { name: "Log in" });
    await fill("Username", "ana");
    await fill("Password", "correct horse battery");
    await fireEvent.submit(screen.getByRole("button", { name: "Log in" }).closest("form")!);

    expect(await screen.findByRole("button", { name: "Set it up" })).toBeInTheDocument();
  });

  it("opens straight away for a browser already logged in, and moves between pages", async () => {
    const { api } = fakeApi({ "GET /setup": { required: false }, "GET /auth/me": ME, "GET /settings": settings(), "GET /auth/passkeys": [] });
    render(App, { api, authenticator: fakeAuthenticator() });

    await screen.findByRole("heading", { name: "Overview" });
    expect(screen.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
    await openMenu("Ana");
    await fireEvent.click(screen.getByRole("link", { name: "Account" }));
    expect(await screen.findByRole("heading", { name: "Account" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Ana/ })).toHaveClass("current");
    await fireEvent.click(screen.getByRole("link", { name: "Settings" }));
    expect(await screen.findByRole("heading", { name: "Settings" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Settings" })).toHaveAttribute("aria-current", "page");
    await fireEvent.click(screen.getByRole("link", { name: "Overview" }));
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
  });

  it("switches the theme from the account's menu", async () => {
    const { api } = fakeApi({ "GET /setup": { required: false }, "GET /auth/me": ME, "GET /settings": settings() });
    render(App, { api, authenticator: fakeAuthenticator() });
    await openMenu("Ana");

    expect(screen.queryByRole("button", { name: "As the browser" })).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Dark" }));
    expect(document.documentElement.dataset.theme).toBe("dark");
    await fireEvent.click(screen.getByRole("button", { name: "As the device" }));
    expect(document.documentElement.dataset.theme).toBeUndefined();
  });

  it("says why it could not start", async () => {
    const { api } = fakeApi({ "GET /setup": refuse(500, "boom") });
    render(App, { api, authenticator: fakeAuthenticator() });

    expect(await screen.findByRole("alert")).toHaveTextContent("The app could not start: Something went wrong (boom).");
  });

  it("logs in with a passkey, and sets one up when offered", async () => {
    const { api, calls } = fakeApi({
      "GET /setup": { required: false },
      "GET /auth/me": refuse(401, "not_authenticated"),
      "POST /auth/passkey-login/options": { challenge: "c" },
      "POST /auth/passkey-login": ME,
      "POST /auth/login": ME,
      "POST /auth/passkeys/options": { challenge: "r" },
      "POST /auth/passkeys": { id: 1, label: "Mac", created_at: "2026-10-18T14:05:00Z", last_used_at: null },
      "GET /settings": settings(),
    });
    const { unmount } = render(App, { api, authenticator: fakeAuthenticator() });
    await fireEvent.click(await screen.findByRole("button", { name: "Log in with a passkey" }));
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
    expect(calls.find((call) => call.path === "/auth/passkey-login")!.body).toEqual({ credential: { pressed: true } });
    unmount();
    localStorage.clear();

    render(App, { api, authenticator: fakeAuthenticator({ builtIn: async () => true }) });
    await screen.findByRole("heading", { name: "Log in" });
    await fill("Username", "ana");
    await fill("Password", "correct horse battery");
    await fireEvent.submit(screen.getByRole("button", { name: "Log in" }).closest("form")!);
    await fireEvent.click(await screen.findByRole("button", { name: "Set it up" }));
    expect(await screen.findByText("Done: next time, log in with your passkey.")).toBeInTheDocument();
    expect(calls.some((call) => call.method === "POST" && call.path === "/auth/passkeys")).toBe(true);
  });

  it("logs out even when the server cannot be told", async () => {
    const { api } = fakeApi({
      "GET /setup": { required: false },
      "GET /auth/me": ME,
      "GET /settings": settings(),
      "POST /auth/logout": refuse(500, "boom"),
    });
    render(App, { api, authenticator: fakeAuthenticator() });
    await openMenu("Ana");
    await fireEvent.click(await screen.findByRole("button", { name: "Log out" }));
    expect(await screen.findByRole("heading", { name: "Log in" })).toBeInTheDocument();
  });

  it("says why setup or a login failed", async () => {
    const { api } = fakeApi({ "GET /setup": { required: true }, "POST /setup": refuse(409, "already_set_up") });
    const { unmount } = render(App, { api, authenticator: fakeAuthenticator() });
    await screen.findByRole("heading", { name: "Welcome" });
    await fireEvent.submit(screen.getByRole("button", { name: "Create the account" }).closest("form")!);
    expect(await screen.findByRole("alert")).toHaveTextContent("The app is already set up; log in instead.");
    unmount();

    const login = fakeApi({
      "GET /setup": { required: false },
      "GET /auth/me": refuse(401, "not_authenticated"),
      "POST /auth/login": refuse(401, "invalid_login"),
    });
    render(App, { api: login.api, authenticator: fakeAuthenticator() });
    await screen.findByRole("heading", { name: "Log in" });
    await fireEvent.submit(screen.getByRole("button", { name: "Log in" }).closest("form")!);
    expect(await screen.findByRole("alert")).toHaveTextContent("That username and password do not match.");
  });

  it("puts the passkey offer away, and explains a failed one", async () => {
    const { api } = fakeApi({
      "GET /setup": { required: false },
      "GET /auth/me": refuse(401, "not_authenticated"),
      "POST /auth/login": ME,
      "POST /auth/passkeys/options": refuse(400, "passkey_expired"),
      "GET /settings": settings(),
    });
    render(App, { api, authenticator: fakeAuthenticator({ builtIn: async () => true }) });
    await screen.findByRole("heading", { name: "Log in" });
    await fireEvent.submit(screen.getByRole("button", { name: "Log in" }).closest("form")!);
    await fireEvent.click(await screen.findByRole("button", { name: "Set it up" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("That took too long; try again.");
    await fireEvent.click(screen.getByRole("button", { name: "Not now" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Set it up" })).not.toBeInTheDocument());
  });
});

describe("the dashboard's pages", () => {
  const answers = () => ({
    "GET /setup": { required: false },
    "GET /auth/me": ME,
    "GET /settings": settings(),
    "GET /overview": overviewData(),
    "GET /domains/example.com": domainData(),
    "GET /domains": ["example.com"],
    "GET /reports": reportPage(),
    "GET /reports/7": report(),
    "GET /alerts": [alert(), alert({ id: 2, status: "acknowledged" }), alert({ id: 3 })],
    "POST /alerts/1/acknowledge": alert({ status: "acknowledged" }),
    "GET /alerts/counts": alertCounts(2),
    "GET /fetcher": fetcherData(),
  });

  it("moves from the overview to a domain, its reports and one report, keeping the right tab current", async () => {
    const { api } = fakeApi(answers());
    render(App, { api, authenticator: fakeAuthenticator() });

    await fireEvent.click(await screen.findByRole("link", { name: "example.com" }));
    expect(await screen.findByRole("heading", { level: 1, name: "example.com" })).toBeInTheDocument();
    const nav = within(screen.getByRole("navigation", { name: "Main navigation" }));
    expect(nav.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");

    await fireEvent.click(await screen.findByRole("link", { name: "Its reports" }));
    expect(await screen.findByRole("heading", { name: "Reports" })).toBeInTheDocument();
    expect(screen.getByLabelText("Domain")).toHaveValue("example.com");
    expect(nav.getByRole("link", { name: "Reports" })).toHaveAttribute("aria-current", "page");

    location.hash = "#/reports/7";
    expect(await screen.findByRole("heading", { name: "google.com on example.com" })).toBeInTheDocument();
    expect(nav.getByRole("link", { name: "Reports" })).toHaveAttribute("aria-current", "page");
  });

  it("opens the alerts and the fetcher, with the open alerts counted on the tab", async () => {
    const { api } = fakeApi(answers());
    render(App, { api, authenticator: fakeAuthenticator() });
    const tab = await screen.findByRole("link", { name: /^Alerts/ });
    await waitFor(() => expect(tab).toHaveTextContent("2"));

    await fireEvent.click(tab);
    expect(await screen.findByRole("heading", { level: 1, name: "Alerts" })).toBeInTheDocument();
    await fireEvent.click((await screen.findAllByRole("button", { name: "Acknowledge" }))[0]!);
    await waitFor(() => expect(screen.getAllByText("Acknowledged").length).toBeGreaterThan(1));

    await fireEvent.click(screen.getByRole("link", { name: "Fetcher" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Fetcher" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Fetcher" })).toHaveAttribute("aria-current", "page");
  });

  it("shows no count on the tab when nothing is open", async () => {
    const { api } = fakeApi({ ...answers(), "GET /alerts/counts": alertCounts(0) });
    render(App, { api, authenticator: fakeAuthenticator() });
    await screen.findByRole("heading", { name: "Overview" });
    await waitFor(() => expect(screen.getByRole("link", { name: /^Alerts/ })).toHaveTextContent(/^Alerts$/));
  });

  it("keeps the count on the tab when counting fails", async () => {
    let fail = false;
    const { api, calls } = fakeApi({
      ...answers(),
      "GET /alerts/counts": () => (fail ? refuse(500, "boom") : alertCounts(3)),
      "POST /alerts/1/acknowledge": () => {
        fail = true;
        return alert({ status: "acknowledged" });
      },
    });
    render(App, { api, authenticator: fakeAuthenticator() });
    const tab = await screen.findByRole("link", { name: /^Alerts/ });
    await waitFor(() => expect(tab).toHaveTextContent("3"));

    await fireEvent.click(tab);
    await fireEvent.click((await screen.findAllByRole("button", { name: "Acknowledge" }))[0]!);
    await waitFor(() => expect(screen.getAllByText("Acknowledged").length).toBeGreaterThan(1));
    const acknowledged = calls.findIndex((call) => call.method === "POST");
    await waitFor(() => expect(calls.slice(acknowledged).some((call) => call.path === "/alerts/counts")).toBe(true));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(screen.getByRole("link", { name: /^Alerts/ })).toHaveTextContent("3");
  });

  it("names the page in the document's title and puts the focus on its heading as it opens", async () => {
    const { api } = fakeApi(answers());
    render(App, { api, authenticator: fakeAuthenticator() });
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    await waitFor(() => expect(document.title).toBe("Overview · DMARC Dashboard"));

    location.hash = "#/domains/example.com";
    const heading = await screen.findByRole("heading", { level: 1, name: "example.com" });
    await waitFor(() => expect(heading).toHaveFocus());
    expect(document.title).toBe("example.com · DMARC Dashboard");

    location.hash = "#/reports/7";
    await waitFor(() => expect(document.title).toBe("Report 7 · DMARC Dashboard"));
    await waitFor(() => expect(screen.getByRole("heading", { level: 1 })).toHaveFocus());
    expect(await screen.findByRole("heading", { level: 1, name: "google.com on example.com" })).toHaveFocus();
  });

  it("keeps the reports' filters in the address, and the focus on the filter as they change", async () => {
    const { api, calls } = fakeApi(answers());
    location.hash = "#/reports?reporter=Yahoo&page=2";
    render(App, { api, authenticator: fakeAuthenticator() });
    const heading = await screen.findByRole("heading", { level: 1, name: "Reports" });
    const reports = () => calls.filter((call) => call.path === "/reports");
    await waitFor(() => expect(reports().at(-1)!.query).toEqual({ reporter: "Yahoo", page: "2", per_page: "50" }));

    const domain = await screen.findByLabelText("Domain");
    await screen.findByRole("option", { name: "example.com" });
    domain.focus();
    await fireEvent.change(domain, { target: { value: "example.com" } });
    await waitFor(() => expect(location.hash).toBe("#/reports?domain=example.com&reporter=Yahoo"));
    await waitFor(() => expect(reports().at(-1)!.query).toEqual({ domain: "example.com", reporter: "Yahoo", page: "1", per_page: "50" }));
    expect(screen.getByRole("heading", { level: 1, name: "Reports" })).toBe(heading);
    expect(domain).toHaveFocus();
  });

  it("returns to the login form when the session ends, and stops asking for data", async () => {
    let session = true;
    const gone = refuse(401, "not_authenticated");
    const { api, calls } = fakeApi({
      ...answers(),
      "GET /auth/me": () => (session ? ME : gone),
      "GET /domains/example.com": () => (session ? domainData() : gone),
      "GET /alerts/counts": () => (session ? alertCounts(2) : gone),
      "POST /auth/login": () => {
        session = true;
        return ME;
      },
    });
    render(App, { api, authenticator: fakeAuthenticator() });
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    session = false;
    location.hash = "#/domains/example.com";
    expect(await screen.findByRole("heading", { name: "Log in" })).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Your session ended; log in again.");
    expect(document.title).toBe("Log in · DMARC Dashboard");
    const asked = calls.length;
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(calls).toHaveLength(asked);

    await fill("Username", "ana");
    await fill("Password", "correct horse battery");
    await fireEvent.submit(screen.getByRole("button", { name: "Log in" }).closest("form")!);
    expect(await screen.findByRole("heading", { level: 1, name: "example.com" })).toBeInTheDocument();
    expect(screen.queryByText("Your session ended; log in again.")).not.toBeInTheDocument();
  });

  it("stays on the login form without the notice when a login is refused", async () => {
    const { api } = fakeApi({
      "GET /setup": { required: false },
      "GET /auth/me": refuse(401, "not_authenticated"),
      "POST /auth/login": refuse(401, "invalid_login"),
    });
    render(App, { api, authenticator: fakeAuthenticator() });
    await screen.findByRole("heading", { name: "Log in" });
    await fill("Username", "ana");
    await fill("Password", "wrong password");
    await fireEvent.submit(screen.getByRole("button", { name: "Log in" }).closest("form")!);
    expect(await screen.findByRole("alert")).toHaveTextContent("That username and password do not match.");
    expect(screen.queryByText("Your session ended; log in again.")).not.toBeInTheDocument();
  });
});
