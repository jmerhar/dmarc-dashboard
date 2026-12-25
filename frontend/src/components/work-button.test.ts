import { fireEvent, render, screen } from "@testing-library/svelte";
import { describe, expect, it, vi } from "vitest";
import { fakeApi, refuse } from "../testing";
import WorkButton from "./WorkButton.svelte";

describe("WorkButton", () => {
  it("asks the fetcher to fetch, and waits for it", async () => {
    const { api, calls } = fakeApi({ "POST /fetcher/requests": { status: 202, body: null } });
    const onRequested = vi.fn();
    render(WorkButton, { api, kind: "fetch", onRequested });
    await fireEvent.click(screen.getByRole("button", { name: "Fetch now" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Asked the fetcher to read the mailbox");
    expect(screen.getByRole("button", { name: "Fetch requested" })).toBeDisabled();
    expect(calls[0]).toMatchObject({ method: "POST", path: "/fetcher/requests", body: { kind: "fetch" } });
    expect(onRequested).toHaveBeenCalled();
  });

  it("shows a request already waiting, and says why one failed", async () => {
    const { api } = fakeApi({ "POST /fetcher/requests": refuse(500, "boom") });
    const { unmount } = render(WorkButton, { api, kind: "dns", pending: true });
    expect(screen.getByRole("button", { name: "DNS check requested" })).toBeDisabled();
    unmount();
    render(WorkButton, { api, kind: "dns" });
    await fireEvent.click(screen.getByRole("button", { name: "Check DNS now" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong (boom).");
    expect(screen.getByRole("button", { name: "Check DNS now" })).toBeEnabled();
  });
});
