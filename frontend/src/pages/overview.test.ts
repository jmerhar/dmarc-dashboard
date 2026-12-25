import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { REFRESH_MS } from "../lib/live";
import { NO_MAILBOX, fakeApi, overviewData, refuse, settings, type Answer } from "../testing";
import Overview from "./Overview.svelte";

afterEach(() => {
  localStorage.clear();
  vi.useRealTimers();
});

function overview(answers: Record<string, Answer> = {}) {
  const { api, calls } = fakeApi({ "GET /settings": settings(), "GET /overview": overviewData(), ...answers });
  render(Overview, { api });
  return calls;
}

const card = (name: string) => within(screen.getByRole("article", { name }));

describe("Overview", () => {
  it("shows the headline figures and a card per domain", async () => {
    const calls = overview();
    expect(screen.getByText("Loading…")).toBeInTheDocument();
    expect(await screen.findByText("12,840", { selector: ".kpi-value" })).toBeInTheDocument();
    expect(screen.getByText("42 reports in 30 days")).toBeInTheDocument();
    expect(screen.getByText("Enforcing", { selector: ".badge" }).closest("article")).toHaveAccessibleName("example.com");
    expect(screen.getByText("97.4%", { selector: ".kpi-value" })).toBeInTheDocument();
    const alerts = screen.getByRole("link", { name: /Open alerts/ });
    expect(alerts).toHaveAttribute("href", "#/alerts");
    expect(alerts).toHaveTextContent("3");
    expect(alerts).toHaveTextContent("2 actionable, 1 suspicious, 0 operational");

    const com = card("example.com");
    expect(com.getByRole("link", { name: "example.com" })).toHaveAttribute("href", "#/domains/example.com");
    expect(com.getByText("Enforcing")).toBeInTheDocument();
    expect(com.getByText("Ready to enforce")).toBeInTheDocument();
    expect(com.getByText("p=reject")).toBeInTheDocument();
    expect(com.getByText("Last report up to 5 Jul 2026")).toBeInTheDocument();
    expect(com.getByRole("img", { name: /^Daily messages for example\.com: 500 messages/ })).toBeInTheDocument();

    const org = card("example.org");
    expect(org.getByText("Partly enforcing pct=50")).toBeInTheDocument();
    expect(org.getByText("Not ready yet")).toBeInTheDocument();
    expect(org.getByText("p=quarantine pct=50")).toBeInTheDocument();
    expect(org.getByRole("link", { name: "2" })).toHaveAttribute("href", "#/alerts");
    expect(org.getByText("No report yet")).toBeInTheDocument();
    expect(org.getByText("No mail in this period.")).toBeInTheDocument();
    expect(calls.find((call) => call.path === "/overview")!.query).toEqual({ days: "30" });
  });

  it("shows a domain without a policy or mail plainly", async () => {
    overview({
      "GET /overview": overviewData({
        messages: 0,
        aligned_pass: 0,
        domains: [{ ...overviewData().domains[1]!, name: "new.example", policy: null, pct: null, policy_status: null, readiness: null, open_alerts: 0 }],
      }),
    });
    await screen.findByRole("article", { name: "new.example" });
    const fresh = card("new.example");
    expect(fresh.getByText("No policy seen")).toBeInTheDocument();
    expect(fresh.getByText("–", { selector: "code" })).toBeInTheDocument();
    expect(screen.getByText("–", { selector: ".kpi-value" })).toBeInTheDocument();
  });

  it("changes the period, remembering it, and asks for that period", async () => {
    const calls = overview();
    await screen.findByRole("article", { name: "example.com" });
    await fireEvent.click(screen.getByRole("button", { name: "90 days" }));
    expect(screen.getByRole("button", { name: "90 days" })).toHaveAttribute("aria-pressed", "true");
    await vi.waitFor(() => expect(calls.filter((call) => call.path === "/overview").at(-1)!.query).toEqual({ days: "90" }));
    expect(localStorage.getItem("dmarc-dashboard:days")).toBe("90");
    expect(await screen.findByText("42 reports in 90 days")).toBeInTheDocument();
    document.body.innerHTML = "";

    const again = overview();
    await vi.waitFor(() => expect(again.find((call) => call.path === "/overview")!.query).toEqual({ days: "90" }));
  });

  it("keeps only the answer for the period last chosen", async () => {
    let answerSlowly: (value: unknown) => void = () => undefined;
    const slow = new Promise((resolve) => (answerSlowly = resolve));
    const { api } = fakeApi({ "GET /settings": settings() });
    const overviewFor = vi.spyOn(api, "overview").mockImplementation(async (days) => {
      if (days === 30) return (await slow) as ReturnType<typeof overviewData>;
      return overviewData({ reports: 7 });
    });
    render(Overview, { api });
    await fireEvent.click(screen.getByRole("button", { name: "7 days" }));
    expect(await screen.findByText("7 reports in 7 days")).toBeInTheDocument();
    answerSlowly(overviewData({ reports: 99 }));
    await vi.waitFor(() => expect(overviewFor).toHaveBeenCalledTimes(2));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(screen.queryByText(/99 reports/)).not.toBeInTheDocument();
  });

  it("refreshes every minute while the tab is visible", async () => {
    vi.useFakeTimers();
    const calls = overview();
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(calls.filter((call) => call.path === "/overview")).toHaveLength(2);
  });

  it("asks for a fetch when no reports have arrived yet, and says how to import old ones", async () => {
    const calls = overview({ "GET /overview": overviewData({ domains: [] }), "POST /fetcher/requests": { status: 202, body: null } });
    expect(await screen.findByRole("heading", { name: "No reports yet" })).toBeInTheDocument();
    expect(screen.getByText("The fetcher checks the mailbox every 30 minutes.")).toBeInTheDocument();
    expect(screen.getByText(/python -m dmarc_dashboard import <path>/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Fetch now" }));
    expect(await screen.findByRole("status")).toHaveTextContent(/Asked the fetcher/);
    expect(calls.find((call) => call.method === "POST")!.body).toEqual({ kind: "fetch" });
  });

  it("asks for a mailbox when none is set up", async () => {
    overview({ "GET /settings": settings({ mailbox: NO_MAILBOX }), "GET /overview": overviewData({ domains: [] }) });
    expect(await screen.findByText(/No mailbox is set up yet/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Set it up" })).toHaveAttribute("href", "#/settings");
    expect(screen.queryByRole("button", { name: "Fetch now" })).not.toBeInTheDocument();
  });

  it("warns in red when the mailbox refused the login", async () => {
    overview({ "GET /settings": settings({ mailbox: { status: "auth_failed", error: "Invalid credentials" } }) });
    const banner = await screen.findByRole("status");
    expect(banner).toHaveClass("bad");
    expect(banner).toHaveTextContent("The mailbox refused the login. Invalid credentials");
  });

  it("says why the overview could not be read", async () => {
    overview({ "GET /overview": refuse(500, "boom") });
    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong (boom).");
    expect(screen.queryByText("Loading…")).not.toBeInTheDocument();
  });

  it("warns when the saved mailbox password can no longer be read", async () => {
    overview({ "GET /settings": settings({ mailbox: { password_unreadable: true, status: "password_unreadable" } }) });
    expect(await screen.findByRole("status")).toHaveTextContent("The saved mailbox password can no longer be read.");
    expect(screen.getByRole("link", { name: "Enter it again" })).toHaveAttribute("href", "#/settings");
  });

  it("lists the ignored domains, and follows one again", async () => {
    let ignored = ["old.example"];
    const calls = overview({
      "GET /overview": () => overviewData({ domains: [], ignored_domains: ignored }),
      "PUT /domains/old.example": () => {
        ignored = [];
        return { name: "old.example", ignored: false };
      },
    });
    const section = within(await screen.findByRole("region", { name: "Ignored domains" }));
    expect(screen.queryByRole("heading", { name: "No reports yet" })).not.toBeInTheDocument();
    expect(section.getByRole("link", { name: "old.example" })).toHaveAttribute("href", "#/domains/old.example");
    await fireEvent.click(section.getByRole("button", { name: "Follow again" }));
    await vi.waitFor(() => expect(screen.queryByRole("region", { name: "Ignored domains" })).not.toBeInTheDocument());
    expect(calls.find((call) => call.method === "PUT")!.body).toEqual({ ignored: false });
  });

  it("says why a domain could not be followed again", async () => {
    overview({ "GET /overview": overviewData({ ignored_domains: ["old.example"] }), "PUT /domains/old.example": refuse(500, "boom") });
    await fireEvent.click(await screen.findByRole("button", { name: "Follow again" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong (boom).");
  });

  it("names the period of the figures shown, not the one still loading", async () => {
    const { api } = fakeApi({ "GET /settings": settings() });
    let answer7: (value: unknown) => void = () => undefined;
    vi.spyOn(api, "overview").mockImplementation(async (days) => {
      if (days === 7) return (await new Promise<unknown>((resolve) => (answer7 = resolve))) as ReturnType<typeof overviewData>;
      return overviewData({ reports: 1 });
    });
    render(Overview, { api });
    expect(await screen.findByText("1 report in 30 days")).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "7 days" }));
    expect(screen.getByText("1 report in 30 days")).toBeInTheDocument();
    answer7(overviewData({ reports: 3 }));
    expect(await screen.findByText("3 reports in 7 days")).toBeInTheDocument();
  });

  it("lets a late failure change nothing once a newer answer is shown", async () => {
    const { api } = fakeApi({ "GET /settings": settings() });
    let fail30: (reason: unknown) => void = () => undefined;
    vi.spyOn(api, "overview").mockImplementation(async (days) => {
      if (days === 30) return await new Promise<never>((_, reject) => (fail30 = reject));
      return overviewData();
    });
    render(Overview, { api });
    await fireEvent.click(screen.getByRole("button", { name: "7 days" }));
    expect(await screen.findByText("42 reports in 7 days")).toBeInTheDocument();
    fail30(new Error("late"));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});
