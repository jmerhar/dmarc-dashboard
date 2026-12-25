import { fireEvent, render, screen } from "@testing-library/svelte";
import { describe, expect, it, vi } from "vitest";
import type { Alerts } from "../lib/api";
import { fakeApi, refuse, settings, type Answer } from "../testing";
import AlertsForm from "./AlertsForm.svelte";

const SAVED = settings().alerts;
const NONE: Alerts = { ...SAVED, notify_url: null, notify_url_set: false };

function form(answers: Record<string, Answer> = {}, alerts: Alerts | null = SAVED, thresholds = true) {
  const { api, calls } = fakeApi({ "PUT /settings/alerts": SAVED, ...answers });
  const onSaved = vi.fn();
  render(AlertsForm, { api, alerts, thresholds, onSaved });
  return { calls, onSaved };
}

const submit = () => fireEvent.submit(screen.getByRole("button", { name: "Save" }).closest("form")!);
const sent = (calls: { method: string; path: string; body: unknown }[], method = "PUT") =>
  calls.filter((call) => call.method === method).at(-1)!.body as Record<string, unknown>;

describe("AlertsForm", () => {
  it("asks for a URL when none is saved, with a link to Apprise's guide", async () => {
    const { calls } = form({}, null, false);
    expect(screen.getByRole("link", { name: "How to write one" })).toHaveAttribute("href", "https://github.com/caronc/apprise/wiki");
    expect(screen.queryByRole("group", { name: "Thresholds" })).not.toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText(/^Notification URL/), { target: { value: " ntfy://ntfy.example.com/dmarc " } });
    await fireEvent.click(screen.getByLabelText("Also notify when an alert resolves"));
    await submit();
    expect(sent(calls)).toEqual({ notify_url: "ntfy://ntfy.example.com/dmarc", notify_resolved: true, thresholds: {} });
  });

  it("keeps the saved URL, shown hidden, unless it is changed", async () => {
    const { calls, onSaved } = form();
    expect(screen.getByText("ntfy://***@ntfy.example.com/dmarc")).toBeInTheDocument();
    expect(screen.queryByLabelText(/^Notification URL/)).not.toBeInTheDocument();
    await submit();
    expect(sent(calls).notify_url).toBeNull();
    await vi.waitFor(() => expect(onSaved).toHaveBeenCalledWith(SAVED));
  });

  it("changes the URL, or goes back to the saved one", async () => {
    const { calls } = form();
    await fireEvent.click(screen.getByRole("button", { name: "Change" }));
    expect(screen.getByText(/Leave it empty to turn notifications off/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Keep the saved URL" }));
    expect(screen.queryByLabelText(/^Notification URL/)).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Change" }));
    await fireEvent.input(screen.getByLabelText(/^Notification URL/), { target: { value: "mailto://a:b@example.com" } });
    await submit();
    expect(sent(calls).notify_url).toBe("mailto://a:b@example.com");
    expect(await screen.findByRole("button", { name: "Change" })).toBeInTheDocument();
  });

  it("clears the URL when it is changed to nothing", async () => {
    const { calls } = form({ "PUT /settings/alerts": NONE });
    await fireEvent.click(screen.getByRole("button", { name: "Change" }));
    await submit();
    expect(sent(calls).notify_url).toBe("");
    expect(await screen.findByLabelText(/^Notification URL/)).toHaveValue("");
    expect(screen.queryByText(/Leave it empty/)).not.toBeInTheDocument();
  });

  it("edits the thresholds, and resets one to its default", async () => {
    const { calls } = form();
    const rate = screen.getByLabelText("DMARC fail rate, in percent");
    expect(rate).toHaveValue(25);
    expect(screen.getByText(/Default 40/)).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: /^Reset to default/ })).toHaveLength(1);
    await fireEvent.input(screen.getByLabelText("Messages a new failing source must send"), { target: { value: "8" } });
    await submit();
    expect(sent(calls).thresholds).toEqual({ warn_rate: 25, min_messages: 8 });

    await fireEvent.click(screen.getByRole("button", { name: "Reset to default: DMARC fail rate, in percent" }));
    expect(rate).toHaveValue(40);
    await fireEvent.input(screen.getByLabelText("Messages a new failing source must send"), { target: { value: "" } });
    await submit();
    expect(sent(calls).thresholds).toEqual({ warn_rate: 40, min_messages: 5 });
  });

  it("explains a refusal", async () => {
    form({ "PUT /settings/alerts": refuse(422, "warn_rate must be between 0 and 100") });
    await submit();
    expect(await screen.findByRole("alert")).toHaveTextContent("Not accepted: warn_rate must be between 0 and 100.");
  });

  it("sends a test to the URL typed, or the saved one", async () => {
    const { calls } = form();
    await fireEvent.click(screen.getByRole("button", { name: "Send a test" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Test notification sent.");
    expect(sent(calls, "POST")).toEqual({ notify_url: null });

    await fireEvent.click(screen.getByRole("button", { name: "Change" }));
    await fireEvent.click(screen.getByRole("button", { name: "Send a test" }));
    expect(sent(calls, "POST")).toEqual({ notify_url: null });
    await fireEvent.input(screen.getByLabelText(/^Notification URL/), { target: { value: " ntfy://example.com/t " } });
    await fireEvent.click(screen.getByRole("button", { name: "Send a test" }));
    expect(sent(calls, "POST")).toEqual({ notify_url: "ntfy://example.com/t" });
  });

  it("says why a test was not sent", async () => {
    form({ "POST /settings/alerts/test": refuse(404, "notifications_off") }, null);
    await fireEvent.click(screen.getByRole("button", { name: "Send a test" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("No notification URL is set; enter one first.");
    document.body.innerHTML = "";

    form({ "POST /settings/alerts/test": refuse(502, "notification_failed") });
    await fireEvent.click(screen.getByRole("button", { name: "Send a test" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The notification could not be sent; check the URL.");
  });

  it("asks for the URL again when the saved one can no longer be read", () => {
    form({}, { ...SAVED, notify_url_unreadable: true });
    expect(screen.getByText(/can no longer be read, so no alert is sent/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Notification URL/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Keep the saved URL" })).not.toBeInTheDocument();
  });
});
