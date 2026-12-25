import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { REFRESH_MS } from "../lib/live";
import { fakeApi, fetcherData, refuse, type Answer } from "../testing";
import Fetcher from "./Fetcher.svelte";

afterEach(() => vi.useRealTimers());

function page(answers: Record<string, Answer> = {}) {
  const { api, calls } = fakeApi({ "GET /fetcher": fetcherData(), ...answers });
  render(Fetcher, { api });
  return calls;
}

const region = (name: string) => within(screen.getByRole("region", { name }));

describe("Fetcher", () => {
  it("shows the mailbox, the recent rounds and messages, and the folders", async () => {
    page();
    expect(screen.getByText("Loading…")).toBeInTheDocument();
    const mailbox = within(await screen.findByRole("region", { name: "Mailbox" }));
    expect(mailbox.getByText("OK")).toBeInTheDocument();
    expect(mailbox.getByText(/^Last read [67] Jul 2026/)).toBeInTheDocument();
    expect(mailbox.getByText("Read every 30 minutes; DNS is checked once a day.")).toBeInTheDocument();

    const runs = region("Recent rounds");
    const ok = runs.getByText("schedule").closest("tr")!;
    expect(ok).toHaveTextContent("OK321");
    const failed = runs.getByText("request").closest("tr")!;
    expect(failed).toHaveTextContent("Failed");
    expect(failed).toHaveTextContent("Timed out");

    const messages = region("Recent messages");
    expect(messages.getByText("Report domain: example.com").closest("tr")).toHaveTextContent(/Imported\s*1 report/);
    expect(messages.getByText("(no subject)").closest("tr")).toHaveTextContent(/Failed\s*Not a report/);

    expect(region("Folders").getByRole("rowheader", { name: "INBOX" }).closest("tr")).toHaveTextContent("INBOX11");
  });

  it("asks for a fetch or a DNS check, and shows what is pending", async () => {
    let pending: string[] = [];
    const calls = page({
      "GET /fetcher": () => fetcherData({ pending }),
      "POST /fetcher/requests": (body: unknown) => {
        pending = [...pending, (body as { kind: string }).kind];
        return { status: 202, body: null };
      },
    });
    const mailbox = within(await screen.findByRole("region", { name: "Mailbox" }));
    await fireEvent.click(mailbox.getByRole("button", { name: "Fetch now" }));
    expect(await mailbox.findByRole("button", { name: "Fetch requested" })).toBeDisabled();
    await fireEvent.click(mailbox.getByRole("button", { name: "Check DNS now" }));
    expect(await mailbox.findByRole("button", { name: "DNS check requested" })).toBeDisabled();
    await vi.waitFor(() => expect(calls.filter((call) => call.path === "/fetcher")).toHaveLength(3));
  });

  it("shows a mailbox that is not set up, or failed, and a fetcher that never ran", async () => {
    page({ "GET /fetcher": fetcherData({ configured: false, mail_status: null, mail_checked_at: null, runs: [], messages: [], folders: [] }) });
    expect(await screen.findByText("No mailbox")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Set it up" })).toHaveAttribute("href", "#/settings");
    expect(screen.getByText("The fetcher has not run yet.")).toBeInTheDocument();
    expect(screen.getByText("No messages read yet.")).toBeInTheDocument();
    expect(screen.getByText("No folder read yet.")).toBeInTheDocument();
    document.body.innerHTML = "";

    page({ "GET /fetcher": fetcherData({ mail_status: "auth_failed", mail_error: "Invalid credentials" }) });
    expect(await screen.findByRole("alert")).toHaveTextContent("The mailbox refused the login. Invalid credentials");
    expect(screen.getByText("Login refused")).toBeInTheDocument();
  });

  it("refreshes every minute while visible", async () => {
    vi.useFakeTimers();
    const calls = page();
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(calls).toHaveLength(2);
  });

  it("says why the fetcher could not be read", async () => {
    page({ "GET /fetcher": refuse(500, "boom") });
    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong (boom).");
  });
});
