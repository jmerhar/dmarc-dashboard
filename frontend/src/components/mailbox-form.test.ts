import { fireEvent, render, screen } from "@testing-library/svelte";
import { describe, expect, it, vi } from "vitest";
import type { Mailbox } from "../lib/api";
import { fakeApi, settings, type Answer } from "../testing";
import MailboxForm from "./MailboxForm.svelte";

const SAVED = settings().mailbox;

function form(answers: Record<string, Answer> = {}, mailbox: Mailbox | null = null) {
  const { api, calls } = fakeApi({ "PUT /settings/mailbox": SAVED, ...answers });
  const onSaved = vi.fn();
  render(MailboxForm, { api, mailbox, onSaved });
  return { calls, onSaved };
}

const fill = (label: string | RegExp, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });
const choose = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const submit = () => fireEvent.submit(screen.getByRole("button", { name: "Save" }).closest("form")!);
const body = (calls: { method: string; path: string; body: unknown }[], path: string) =>
  calls.find((call) => call.path === path)!.body as Record<string, unknown>;

describe("MailboxForm", () => {
  it("starts on Gmail's server, with its hint", () => {
    form();
    expect(screen.getByLabelText("Provider")).toHaveValue("gmail");
    expect(screen.getByLabelText("Server")).toHaveValue("imap.gmail.com");
    expect(screen.getByLabelText("Port")).toHaveValue(993);
    expect(screen.getByText(/Use an app password; it needs 2-Step Verification/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Folders/)).toHaveValue("INBOX");
  });

  it("fills the server in from a preset, and leaves it alone for Other", async () => {
    form();
    await choose("Security", "starttls");
    await choose("Provider", "icloud");
    expect(screen.getByLabelText("Server")).toHaveValue("imap.mail.me.com");
    expect(screen.getByLabelText("Security")).toHaveValue("tls");
    expect(screen.getByText(/app-specific password/)).toBeInTheDocument();
    await choose("Provider", "outlook");
    expect(screen.getByLabelText("Server")).toHaveValue("outlook.office365.com");
    expect(screen.queryByText(/app-specific password/)).not.toBeInTheDocument();
    await choose("Provider", "other");
    expect(screen.getByLabelText("Server")).toHaveValue("outlook.office365.com");
  });

  it("saves what was entered", async () => {
    const { calls, onSaved } = form();
    await choose("Provider", "other");
    await fill("Server", " imap.example.com ");
    await fill("Port", "143");
    await choose("Security", "starttls");
    await fill("Username", " dmarc@example.com ");
    await fill("Password", "app password");
    await fill(/^Folders/, "INBOX\n\n  DMARC \n");
    await fill(/^Read reports since/, "2026-07-01");
    await fill(/^Fetch every/, "60");
    await choose(/^After fetching/, "move");
    await fill("Move to folder", " Archive ");
    await fill(/^Search criteria/, ' FROM "dmarc" ');
    await submit();

    await vi.waitFor(() => expect(onSaved).toHaveBeenCalledWith(SAVED));
    expect(body(calls, "/settings/mailbox")).toEqual({
      host: "imap.example.com",
      port: 143,
      security: "starttls",
      username: "dmarc@example.com",
      password: "app password",
      folders: ["INBOX", "DMARC"],
      search: 'FROM "dmarc"',
      after_fetch: "move",
      after_fetch_folder: "Archive",
      fetch_interval_minutes: 60,
      fetch_since: "2026-07-01",
    });
  });

  it("sends INBOX for empty folders, and fills in emptied numbers", async () => {
    const { calls } = form();
    await fill(/^Folders/, "  \n");
    await fill("Port", "");
    await fill(/^Fetch every/, "");
    await choose(/^After fetching/, "read");
    await submit();
    expect(body(calls, "/settings/mailbox")).toMatchObject({
      folders: ["INBOX"],
      port: 993,
      fetch_interval_minutes: 30,
      password: null,
      after_fetch: "read",
      after_fetch_folder: null,
      fetch_since: null,
      search: null,
    });
  });

  it("starts from the saved mailbox, and keeps its password unless one is typed", async () => {
    const { calls } = form({}, { ...SAVED, search: "UNSEEN", after_fetch: "move", after_fetch_folder: "Done" });
    expect(screen.getByLabelText("Provider")).toHaveValue("other");
    expect(screen.getByLabelText("Server")).toHaveValue("imap.example.com");
    expect(screen.getByLabelText(/^Folders/)).toHaveValue("INBOX\nDMARC");
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(screen.getByLabelText("Password")).toHaveAttribute("placeholder", "unchanged");
    expect(screen.getByLabelText("Password")).not.toBeRequired();
    expect(screen.getByLabelText("Move to folder")).toHaveValue("Done");
    expect(screen.getByLabelText(/^Search criteria/)).toHaveValue("UNSEEN");
    await submit();
    expect(body(calls, "/settings/mailbox").password).toBeNull();
  });

  it("recognises a provider's saved server, and clears the password once saved", async () => {
    form({}, { ...SAVED, host: "imap.fastmail.com" });
    expect(screen.getByLabelText("Provider")).toHaveValue("fastmail");
    await fill("Password", "new secret");
    await submit();
    expect(await screen.findByLabelText("Password")).toHaveValue("");
  });

  it("starts from a saved mailbox that has no server yet", () => {
    form({}, { ...SAVED, host: null, username: null, password_set: false });
    expect(screen.getByLabelText("Provider")).toHaveValue("gmail");
    expect(screen.getByLabelText("Password")).toBeRequired();
  });

  it("explains a refusal, field by field", async () => {
    form({
      "PUT /settings/mailbox": {
        status: 422,
        body: { detail: [{ loc: ["body"], msg: "Value error, moving messages needs a folder to move them to" }] },
      },
    });
    await submit();
    expect(await screen.findByRole("alert")).toHaveTextContent("Not accepted: moving messages needs a folder to move them to.");
  });

  it("shows what a connection test found in each folder", async () => {
    const { calls, onSaved } = form({
      "POST /settings/mailbox/test": {
        ok: true,
        auth_failed: false,
        problem: null,
        folders: [
          { folder: "INBOX", exists: true, candidates: 12 },
          { folder: "DMARC", exists: true, candidates: 1 },
        ],
      },
    });
    await fill(/^Folders/, "INBOX\nDMARC");
    await fireEvent.click(screen.getByRole("button", { name: "Test connection" }));
    const result = await screen.findByRole("status");
    expect(result).toHaveTextContent("Connected.");
    expect(result).toHaveTextContent("INBOX: 12 messages to read");
    expect(result).toHaveTextContent("DMARC: 1 message to read");
    expect(body(calls, "/settings/mailbox/test").folders).toEqual(["INBOX", "DMARC"]);
    expect(onSaved).not.toHaveBeenCalled();
  });

  it("says which folder a test could not find", async () => {
    form({
      "POST /settings/mailbox/test": { ok: false, folders: [{ folder: "DMARC", exists: false, candidates: 0 }] },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Test connection" }));
    const result = await screen.findByRole("alert");
    expect(result).toHaveTextContent("Connected, but a folder was not found.");
    expect(result).toHaveTextContent("DMARC: not found");
  });

  it("says why a test could not log in or connect", async () => {
    form({ "POST /settings/mailbox/test": { ok: false, auth_failed: true, problem: "[AUTHENTICATIONFAILED] Invalid credentials" } });
    await fireEvent.click(screen.getByRole("button", { name: "Test connection" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The server refused the login. [AUTHENTICATIONFAILED] Invalid credentials");
    document.body.innerHTML = "";

    form({ "POST /settings/mailbox/test": { ok: false, auth_failed: false, problem: "Connection timed out" } });
    await fireEvent.click(screen.getByRole("button", { name: "Test connection" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not connect. Connection timed out");
  });

  it("explains a test the API refused", async () => {
    form({ "POST /settings/mailbox/test": { status: 422, body: { detail: "password_required" } } });
    await fireEvent.click(screen.getByRole("button", { name: "Test connection" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Enter the mailbox's password.");
  });

  it("keeps the saved password for the same mailbox, and asks for it for another server or account", async () => {
    form({ "PUT /settings/mailbox": { ...SAVED, host: "imap.example.net" } }, SAVED);
    const password = () => screen.getByLabelText(/^Password/);
    expect(password()).not.toBeRequired();
    expect(password()).toHaveAttribute("placeholder", "unchanged");
    await choose("Provider", "other");
    await fill("Server", "imap.example.net");
    expect(password()).toBeRequired();
    expect(password()).toHaveAttribute("placeholder", "");
    expect(screen.getByText("Another server or account needs its password.")).toBeInTheDocument();
    await fill("Server", "imap.example.com");
    expect(password()).not.toBeRequired();
    await fill("Username", "other@example.com");
    expect(password()).toBeRequired();
    await fill("Username", "dmarc@example.com");
    await choose("Security", "starttls");
    expect(password()).toBeRequired();
    await choose("Security", "tls");
    await fill("Port", "143");
    expect(password()).toBeRequired();
    await fill("Port", "993");
    await fill("Server", "imap.example.net");
    await fill(/^Password/, "secret");
    await submit();
    await vi.waitFor(() => expect(password()).not.toBeRequired());
  });

  it("asks for the password again when the saved one can no longer be read", () => {
    form({}, { ...SAVED, password_unreadable: true, status: "password_unreadable" });
    expect(screen.getByLabelText(/^Password/)).toBeRequired();
    expect(screen.getByText("The saved password can no longer be read; enter it again.")).toBeInTheDocument();
  });

  it("compares against a saved mailbox without a server or account", async () => {
    form({}, { ...SAVED, host: null, username: null });
    expect(screen.getByLabelText(/^Password/)).toBeRequired();
  });
});
