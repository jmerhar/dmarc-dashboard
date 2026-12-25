import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { describe, expect, it } from "vitest";
import { NO_MAILBOX, fakeApi, refuse, settings, type Answer } from "../testing";
import Settings from "./Settings.svelte";

function page(answers: Record<string, Answer> = {}, saved = settings()) {
  const { api, calls } = fakeApi({ "GET /settings": saved, ...answers });
  render(Settings, { api });
  return calls;
}

const section = (name: string) => screen.getByRole("region", { name });

describe("Settings", () => {
  it("shows when the mailbox was last read, day first", async () => {
    page();
    const mailbox = await screen.findByRole("region", { name: "Mailbox" });
    expect(within(mailbox).getByText(/^Last read/)).toHaveTextContent(/^Last read [67] Jul 2026, \d\d:05\.$/);
  });

  it("says when the mailbox is not set up, or not read yet", async () => {
    page({}, settings({ mailbox: NO_MAILBOX }));
    expect(await screen.findByText(/No mailbox is set up yet/)).toBeInTheDocument();
    document.body.innerHTML = "";

    page({}, settings({ mailbox: { status: null, checked_at: null } }));
    expect(await screen.findByText("Not read yet; the fetcher reads it shortly.")).toBeInTheDocument();
  });

  it("shows why the mailbox failed last time", async () => {
    page({}, settings({ mailbox: { status: "auth_failed", error: "Invalid credentials" } }));
    const mailbox = await screen.findByRole("region", { name: "Mailbox" });
    expect(within(mailbox).getByText(/refused the login/).parentElement).toHaveTextContent(
      /^The mailbox refused the login\. Invalid credentials Checked [67] Jul 2026, \d\d:05\.$/,
    );
    document.body.innerHTML = "";

    page({}, settings({ mailbox: { status: "error", error: null, checked_at: null } }));
    expect(await screen.findByText("The mailbox could not be read.")).toBeInTheDocument();
  });

  it("saves the mailbox, keeping the password, and shows it is waiting to be read", async () => {
    const calls = page({ "PUT /settings/mailbox": settings({ mailbox: { status: null } }).mailbox });
    await screen.findByRole("region", { name: "Mailbox" });
    const form = within(section("Mailbox"));
    expect(form.getByLabelText("Password")).toHaveAttribute("placeholder", "unchanged");
    await fireEvent.submit(form.getByRole("button", { name: "Save" }).closest("form")!);
    expect(await form.findByRole("status")).toHaveTextContent("Mailbox saved; the fetcher reads it shortly.");
    expect(form.getByText("Not read yet; the fetcher reads it shortly.")).toBeInTheDocument();
    expect(calls.find((call) => call.method === "PUT")!.body).toMatchObject({
      host: "imap.example.com",
      password: null,
      folders: ["INBOX", "DMARC"],
      fetch_since: "2026-07-01",
    });
  });

  it("saves the alerts with their thresholds", async () => {
    const calls = page({ "PUT /settings/alerts": settings().alerts });
    await screen.findByRole("region", { name: "Alerts" });
    const alerts = within(section("Alerts"));
    await fireEvent.click(alerts.getByRole("button", { name: /^Reset to default/ }));
    await fireEvent.submit(alerts.getByRole("button", { name: "Save" }).closest("form")!);
    expect(await alerts.findByRole("status")).toHaveTextContent("Alerts saved.");
    expect(calls.find((call) => call.method === "PUT")!.body).toEqual({
      notify_url: null,
      notify_resolved: false,
      thresholds: { warn_rate: 40, min_messages: 5 },
    });
  });

  it("turns the lookups on and off, crediting DB-IP with a link", async () => {
    const calls = page({
      "PUT /settings/enrichment": { geoip_enabled: false, rdns_enabled: true, attribution: "IP geolocation by DB-IP" },
    });
    await screen.findByRole("region", { name: "Lookups" });
    const lookups = within(section("Lookups"));
    expect(lookups.getByRole("link", { name: /DB-IP/ })).toHaveAttribute("href", "https://db-ip.com");
    expect(lookups.getByLabelText(/country and network/)).toBeChecked();
    await fireEvent.click(lookups.getByLabelText(/country and network/));
    await fireEvent.click(lookups.getByLabelText(/reverse DNS/));
    await fireEvent.submit(lookups.getByRole("button", { name: "Save" }).closest("form")!);
    expect(await lookups.findByRole("status")).toHaveTextContent("Saved.");
    expect(calls.find((call) => call.method === "PUT")!.body).toEqual({ geoip_enabled: false, rdns_enabled: true });
  });

  it("says why the lookups could not be saved", async () => {
    page({ "PUT /settings/enrichment": refuse(500, "boom") });
    await screen.findByRole("region", { name: "Lookups" });
    const lookups = within(section("Lookups"));
    await fireEvent.submit(lookups.getByRole("button", { name: "Save" }).closest("form")!);
    expect(await lookups.findByRole("alert")).toHaveTextContent("Something went wrong (boom).");
  });

  it("says why the settings could not be read", async () => {
    page({ "GET /settings": refuse(500, "boom") });
    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong (boom).");
  });

  it("says when the saved password can no longer be read", async () => {
    page({}, settings({ mailbox: { password_unreadable: true, status: "password_unreadable" } }));
    expect(await screen.findByText("The saved password can no longer be read.")).toBeInTheDocument();
  });
});
