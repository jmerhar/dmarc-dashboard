import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Api } from "../lib/api";
import { REFRESH_MS } from "../lib/live";
import { parseRoute } from "../lib/routes";
import { fakeApi, refuse, reportPage, type Answer } from "../testing";
import Reports from "./Reports.svelte";

let unfollow: (() => void) | undefined;

afterEach(() => {
  vi.useRealTimers();
  unfollow?.();
  unfollow = undefined;
  location.hash = "";
});

/**
 * The page at `hash`, following the address as the app does: a new hash gives the same page new
 * filters rather than a new page.
 */
function show(api: Api, hash = "#/reports") {
  location.hash = hash;
  const props = () => {
    const route = parseRoute(location.hash);
    return route.page === "reports" ? { domain: route.domain, reporter: route.reporter, page: route.number } : {};
  };
  const { rerender } = render(Reports, { api, ...props() });
  const follow = () => void rerender(props());
  addEventListener("hashchange", follow);
  unfollow = () => removeEventListener("hashchange", follow);
}

function page(answers: Record<string, Answer> = {}, hash?: string) {
  const { api, calls } = fakeApi({ "GET /reports": reportPage(), "GET /domains": ["example.com", "example.org"], ...answers });
  show(api, hash);
  return calls;
}

const asked = (calls: ReturnType<typeof page>) => calls.filter((call) => call.path === "/reports").at(-1)!.query;

describe("Reports", () => {
  it("lists the reports, the latest first, each linking to its page under the UTC days it covers", async () => {
    const calls = page({ "GET /reports": reportPage({ total: 1 }) });
    expect(screen.getByText("Loading…")).toBeInTheDocument();
    await screen.findByText("1 report");
    const link = screen.getAllByRole("link").find((one) => one.getAttribute("href") === "#/reports/7")!;
    expect(link).toHaveTextContent(/^5 Jul 2026$/);
    const row = link.closest("tr")!;
    expect(row).toHaveTextContent("example.comgoogle.com1,20091.7%p=reject");
    expect(within(screen.getAllByRole("row")[2]!).getByText("–", { selector: "td:last-child" })).toBeInTheDocument();
    expect(asked(calls)).toEqual({ page: "1", per_page: "50" });
    await vi.waitFor(() => expect(within(screen.getByLabelText("Domain")).getAllByRole("option")).toHaveLength(3));
    expect(within(screen.getByLabelText("Reporter")).getAllByRole("option").map((option) => option.textContent)).toEqual([
      "All reporters",
      "google.com",
      "Yahoo",
    ]);
  });

  it("counts the reports in the plural", async () => {
    page({ "GET /reports": reportPage({ total: 2 }) });
    expect(await screen.findByText("2 reports")).toBeInTheDocument();
  });

  it("filters by domain and reporter, from the first page again, keeping them in the address", async () => {
    const calls = page({ "GET /reports": reportPage({ total: 120 }) });
    await screen.findByText("Page 1 of 3");
    await screen.findByRole("option", { name: "example.org" });
    await fireEvent.click(screen.getByRole("button", { name: "Older" }));
    await vi.waitFor(() => expect(asked(calls)).toMatchObject({ page: "2" }));
    expect(location.hash).toBe("#/reports?page=2");
    await fireEvent.change(screen.getByLabelText("Domain"), { target: { value: "example.org" } });
    await vi.waitFor(() => expect(asked(calls)).toEqual({ domain: "example.org", page: "1", per_page: "50" }));
    expect(location.hash).toBe("#/reports?domain=example.org");
    await fireEvent.change(screen.getByLabelText("Reporter"), { target: { value: "Yahoo" } });
    await vi.waitFor(() => expect(asked(calls)).toEqual({ domain: "example.org", reporter: "Yahoo", page: "1", per_page: "50" }));
    expect(location.hash).toBe("#/reports?domain=example.org&reporter=Yahoo");
  });

  it("opens on the filters and page the address names, even ones not in the lists", async () => {
    const calls = page({ "GET /reports": reportPage({ total: 120, reporters: [] }) }, "#/reports?domain=gone.example&reporter=Gone&page=2");
    expect(await screen.findByText("Page 2 of 3")).toBeInTheDocument();
    expect(asked(calls)).toEqual({ domain: "gone.example", reporter: "Gone", page: "2", per_page: "50" });
    expect(screen.getByLabelText("Domain")).toHaveValue("gone.example");
    expect(screen.getByLabelText("Reporter")).toHaveValue("Gone");
  });

  it("pages through, newer and older", async () => {
    const calls = page({ "GET /reports": reportPage({ total: 120 }) });
    expect(await screen.findByRole("button", { name: "Newer" })).toBeDisabled();
    await fireEvent.click(screen.getByRole("button", { name: "Older" }));
    await screen.findByText("Page 2 of 3");
    await fireEvent.click(screen.getByRole("button", { name: "Older" }));
    expect(await screen.findByText("Page 3 of 3")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Older" })).toBeDisabled();
    await fireEvent.click(screen.getByRole("button", { name: "Newer" }));
    await vi.waitFor(() => expect(asked(calls)).toMatchObject({ page: "2" }));
  });

  it("says when no report matches the filters", async () => {
    page({ "GET /reports": reportPage({ total: 0, reports: [] }) }, "#/reports?domain=gone.example");
    expect(await screen.findByText("No reports match.")).toBeInTheDocument();
  });

  it("says when there are no reports at all", async () => {
    page({ "GET /reports": reportPage({ total: 0, reports: [] }) });
    expect(await screen.findByText("No reports yet.")).toBeInTheDocument();
  });

  it("keeps only the answer for the filters last chosen, and refreshes every minute", async () => {
    vi.useFakeTimers();
    const { api } = fakeApi({ "GET /domains": ["example.com", "example.org"] });
    let answerSlowly: (value: unknown) => void = () => undefined;
    const reports = vi.spyOn(api, "reports").mockImplementation(async (query) => {
      if (!query?.domain) return (await new Promise<unknown>((resolve) => (answerSlowly = resolve))) as ReturnType<typeof reportPage>;
      return reportPage({ total: 5 });
    });
    show(api as Api);
    await vi.advanceTimersByTimeAsync(0);
    await fireEvent.change(screen.getByLabelText("Domain"), { target: { value: "example.org" } });
    await vi.advanceTimersByTimeAsync(0);
    expect(screen.getByText("5 reports")).toBeInTheDocument();
    answerSlowly(reportPage({ total: 99 }));
    await vi.advanceTimersByTimeAsync(0);
    expect(screen.getByText("5 reports")).toBeInTheDocument();
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(reports).toHaveBeenCalledTimes(3);
  });

  it("lets a late failure or a late answer change nothing once newer reports are shown", async () => {
    const { api } = fakeApi({ "GET /domains": [] });
    let failSlowly: (reason: unknown) => void = () => undefined;
    vi.spyOn(api, "reports").mockImplementation(async (query) => {
      if (!query?.domain) return await new Promise<never>((_, reject) => (failSlowly = reject));
      return reportPage({ total: 5 });
    });
    show(api as Api);
    await vi.waitFor(() => expect(api.reports).toHaveBeenCalled());
    location.hash = "#/reports?domain=example.org";
    expect(await screen.findByText("5 reports")).toBeInTheDocument();
    failSlowly(new Error("late"));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("says why the reports could not be read", async () => {
    page({ "GET /reports": refuse(500, "boom"), "GET /domains": refuse(500, "boom") });
    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong (boom).");
  });
});
