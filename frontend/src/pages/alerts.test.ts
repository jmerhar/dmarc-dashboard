import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { REFRESH_MS } from "../lib/live";
import { alert, fakeApi, refuse, type Answer } from "../testing";
import Alerts from "./Alerts.svelte";

afterEach(() => vi.useRealTimers());

const ACTIVE = [alert(), alert({ id: 2, kind: "operational", domain: null, status: "acknowledged", title: "The mailbox stopped answering" })];

function page(answers: Record<string, Answer> = {}) {
  const { api, calls } = fakeApi({ "GET /alerts": ACTIVE, ...answers });
  const onChanged = vi.fn();
  render(Alerts, { api, onChanged });
  return { calls, onChanged };
}

const item = (title: string) => within(screen.getByRole("heading", { name: title }).closest("li")!);

describe("Alerts", () => {
  it("lists the active alerts with their kind, domain, times and status", async () => {
    const { calls } = page();
    expect(screen.getByText("Loading…")).toBeInTheDocument();
    const open = item((await screen.findByRole("heading", { name: /does not enforce/ })).textContent!);
    expect(open.getByText("Actionable")).toBeInTheDocument();
    expect(open.getByText("Open")).toBeInTheDocument();
    expect(open.getByRole("link", { name: "example.com" })).toHaveAttribute("href", "#/domains/example.com");
    expect(open.getByText(/^First seen 1 Jul 2026, \d\d:00 · last seen 6 Jul 2026/)).toBeInTheDocument();
    const acknowledged = item("The mailbox stopped answering");
    expect(acknowledged.getByText("Operational")).toBeInTheDocument();
    expect(acknowledged.queryByRole("link")).not.toBeInTheDocument();
    expect(calls[0]!.query).toEqual({ show: "active" });
    expect(screen.getByRole("button", { name: "Active" })).toHaveAttribute("aria-pressed", "true");
  });

  it("acknowledges an alert and opens one again", async () => {
    const { calls, onChanged } = page({
      "POST /alerts/1/acknowledge": alert({ status: "acknowledged" }),
      "POST /alerts/2/unacknowledge": { ...ACTIVE[1], status: "open" },
    });
    await screen.findByRole("heading", { name: /does not enforce/ });
    await fireEvent.click(item("example.com does not enforce its policy").getByRole("button", { name: "Acknowledge" }));
    expect(await item("example.com does not enforce its policy").findByText("Acknowledged")).toBeInTheDocument();
    await fireEvent.click(item("The mailbox stopped answering").getByRole("button", { name: "Unacknowledge" }));
    expect(await item("The mailbox stopped answering").findByRole("button", { name: "Acknowledge" })).toBeInTheDocument();
    expect(calls.filter((call) => call.method === "POST").map((call) => call.path)).toEqual(["/alerts/1/acknowledge", "/alerts/2/unacknowledge"]);
    expect(onChanged).toHaveBeenCalledTimes(2);
  });

  it("says why an alert could not be acknowledged", async () => {
    page({ "POST /alerts/1/acknowledge": refuse(409, "resolved") });
    await screen.findByRole("heading", { name: /does not enforce/ });
    await fireEvent.click(screen.getByRole("button", { name: "Acknowledge" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("That alert has already resolved.");
  });

  it("switches to the resolved alerts, and to all of them", async () => {
    const { api, calls } = fakeApi({});
    vi.spyOn(api, "alerts").mockImplementation(async (show) =>
      show === "resolved" ? [alert({ status: "resolved", resolved_at: "2026-07-07T08:00:00Z" })] : [],
    );
    render(Alerts, { api });
    expect(await screen.findByText("No active alerts: all is well.")).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Resolved" }));
    expect(await screen.findByText(/resolved 7 Jul 2026/)).toBeInTheDocument();
    expect(screen.getByText("Resolved", { selector: ".badge" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Acknowledge/ })).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "All" }));
    expect(await screen.findByText("No alerts yet.")).toBeInTheDocument();
    expect(calls).toHaveLength(0);
  });

  it("says so when no alert ever resolved", async () => {
    page({ "GET /alerts": [] });
    await screen.findByText("No active alerts: all is well.");
    await fireEvent.click(screen.getByRole("button", { name: "Resolved" }));
    expect(await screen.findByText("No resolved alerts.")).toBeInTheDocument();
  });

  it("keeps only the answer for the tab last chosen, and refreshes every minute", async () => {
    vi.useFakeTimers();
    const { api } = fakeApi({});
    let answerSlowly: (value: unknown) => void = () => undefined;
    const list = vi.spyOn(api, "alerts").mockImplementation(async (show) => {
      if (show === "active") return (await new Promise<unknown>((resolve) => (answerSlowly = resolve))) as typeof ACTIVE;
      return [];
    });
    render(Alerts, { api });
    await fireEvent.click(screen.getByRole("button", { name: "All" }));
    await vi.advanceTimersByTimeAsync(0);
    answerSlowly(ACTIVE);
    await vi.advanceTimersByTimeAsync(0);
    expect(screen.getByText("No alerts yet.")).toBeInTheDocument();
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(list).toHaveBeenCalledTimes(3);
  });

  it("says why the alerts could not be read", async () => {
    page({ "GET /alerts": refuse(500, "boom") });
    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong (boom).");
  });

  it("keeps an acknowledgement when a refresh asked before it answers after it", async () => {
    vi.useFakeTimers();
    const { api } = fakeApi({ "POST /alerts/1/acknowledge": alert({ status: "acknowledged" }) });
    let answerLate: (value: unknown) => void = () => undefined;
    let asked = 0;
    vi.spyOn(api, "alerts").mockImplementation(async () => {
      asked += 1;
      if (asked === 1) return ACTIVE;
      return (await new Promise<unknown>((resolve) => (answerLate = resolve))) as typeof ACTIVE;
    });
    render(Alerts, { api });
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(asked).toBe(2);
    await fireEvent.click(item("example.com does not enforce its policy").getByRole("button", { name: "Acknowledge" }));
    await vi.advanceTimersByTimeAsync(0);
    expect(item("example.com does not enforce its policy").getByText("Acknowledged")).toBeInTheDocument();
    answerLate(ACTIVE);
    await vi.advanceTimersByTimeAsync(0);
    expect(item("example.com does not enforce its policy").getByText("Acknowledged")).toBeInTheDocument();
    expect(document.querySelector(".refreshing")).toBeNull();
  });
});
