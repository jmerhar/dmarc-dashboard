import { fireEvent, render, screen } from "@testing-library/svelte";
import { describe, expect, it, vi } from "vitest";
import { ME, fakeApi, refuse, settings, type Answer } from "../testing";
import Setup from "./Setup.svelte";

function wizard(answers: Record<string, Answer> = {}) {
  const { api, calls } = fakeApi({ "POST /setup": ME, "PUT /settings/mailbox": settings().mailbox, ...answers });
  const onAccount = vi.fn();
  const onDone = vi.fn();
  render(Setup, { api, onAccount, onDone });
  return { calls, onAccount, onDone };
}

const fill = (label: string | RegExp, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });

async function makeAccount(): Promise<void> {
  await fill("Name", "Ana");
  await fill("Username", "ana");
  await fill(/^Password/, "correct horse battery");
  await fireEvent.submit(screen.getByRole("button", { name: "Create the account" }).closest("form")!);
  await screen.findByRole("heading", { name: "Connect the mailbox" });
}

const current = () => screen.getByRole("list", { name: "Setup steps" }).querySelector('[aria-current="step"]');

describe("Setup", () => {
  it("makes the account, saves the mailbox and the alerts, and finishes", async () => {
    const { calls, onAccount, onDone } = wizard({
      "PUT /settings/alerts": settings().alerts,
    });
    expect(current()).toHaveTextContent("Account");
    await makeAccount();
    expect(onAccount).toHaveBeenCalledWith(ME);
    expect(calls[0]!.body).toEqual({ name: "Ana", login: "ana", password: "correct horse battery" });
    expect(current()).toHaveTextContent("Mailbox");

    await fill("Username", "dmarc@gmail.example");
    await fill("Password", "app password");
    await fireEvent.submit(screen.getByRole("button", { name: "Save and continue" }).closest("form")!);
    await screen.findByRole("heading", { name: "Alerts" });
    expect(current()).toHaveTextContent("Alerts");
    expect(calls.find((call) => call.path === "/settings/mailbox")!.body).toMatchObject({
      host: "imap.gmail.com",
      username: "dmarc@gmail.example",
      password: "app password",
    });

    await fill(/^Notification URL/, "ntfy://ntfy.example.com/dmarc");
    await fireEvent.submit(screen.getByRole("button", { name: "Finish" }).closest("form")!);
    await vi.waitFor(() => expect(onDone).toHaveBeenCalledOnce());
    expect(calls.find((call) => call.path === "/settings/alerts")!.body).toEqual({
      notify_url: "ntfy://ntfy.example.com/dmarc",
      notify_resolved: false,
      thresholds: {},
    });
  });

  it("skips the mailbox and the alerts", async () => {
    const { calls, onDone } = wizard();
    await makeAccount();
    await fireEvent.click(screen.getByRole("button", { name: "Skip for now" }));
    await screen.findByRole("heading", { name: "Alerts" });
    await fireEvent.click(screen.getByRole("button", { name: "Skip for now" }));
    expect(onDone).toHaveBeenCalledOnce();
    expect(calls.map((call) => call.path)).toEqual(["/setup"]);
  });

  it("says why the account could not be made, and stays on that step", async () => {
    const { onAccount } = wizard({ "POST /setup": refuse(422, "password_too_short") });
    await fireEvent.submit(screen.getByRole("button", { name: "Create the account" }).closest("form")!);
    expect(await screen.findByRole("alert")).toHaveTextContent("The password needs at least 10 characters.");
    expect(onAccount).not.toHaveBeenCalled();
    expect(current()).toHaveTextContent("Account");
  });

  it("says why the mailbox could not be saved, and stays on that step", async () => {
    wizard({ "PUT /settings/mailbox": refuse(422, "password_required") });
    await makeAccount();
    await fireEvent.submit(screen.getByRole("button", { name: "Save and continue" }).closest("form")!);
    expect(await screen.findByRole("alert")).toHaveTextContent("Enter the mailbox's password.");
    expect(current()).toHaveTextContent("Mailbox");
  });
});
