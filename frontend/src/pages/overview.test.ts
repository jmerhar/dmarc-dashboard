import { render, screen } from "@testing-library/svelte";
import { tick } from "svelte";
import { describe, expect, it, vi } from "vitest";
import { NO_MAILBOX, fakeApi, refuse, settings, type Answer } from "../testing";
import Overview from "./Overview.svelte";

function overview(answer: Answer) {
  const { api, calls } = fakeApi({ "GET /settings": answer });
  render(Overview, { api });
  return calls;
}

describe("Overview", () => {
  it("says where the reports will be, with nothing to warn about", async () => {
    const calls = overview(settings());
    expect(screen.getByText("Reports will appear here once the fetcher has read them.")).toBeInTheDocument();
    await vi.waitFor(() => expect(calls).toHaveLength(1));
    await tick();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByText(/No mailbox is set up yet/)).not.toBeInTheDocument();
  });

  it("asks for a mailbox when none is set up", async () => {
    overview(settings({ mailbox: NO_MAILBOX }));
    expect(await screen.findByText(/No mailbox is set up yet/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Set it up" })).toHaveAttribute("href", "#/settings");
  });

  it("warns in red when the mailbox refused the login or could not be read", async () => {
    overview(settings({ mailbox: { status: "auth_failed", error: "Invalid credentials" } }));
    const banner = await screen.findByRole("alert");
    expect(banner).toHaveClass("bad");
    expect(banner).toHaveTextContent("The mailbox refused the login. Invalid credentials");
    expect(screen.getByRole("link", { name: "Check the settings" })).toHaveAttribute("href", "#/settings");
    document.body.innerHTML = "";

    overview(settings({ mailbox: { status: "error", error: null } }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The mailbox could not be read.");
  });

  it("says why the settings could not be read", async () => {
    overview(refuse(500, "boom"));
    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong (boom).");
  });
});
