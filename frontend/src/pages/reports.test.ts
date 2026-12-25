import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Api } from "../lib/api";
import { REFRESH_MS } from "../lib/live";
import { fakeApi, refuse, reportPage, type Answer } from "../testing";
import Reports from "./Reports.svelte";

afterEach(() => vi.useRealTimers());

function page(answers: Record<string, Answer> = {}, domain?: string) {
  const { api, calls } = fakeApi({ "GET /reports": reportPage(), "GET /domains": ["example.com", "example.org"], ...answers });
  render(Reports, { api, domain });
  return calls;
}

const asked = (calls: ReturnType<typeof page>) => calls.filter((call) => call.path === "/reports").at(-1)!.query;

describe("Reports", () => {
  it("lists the reports, the latest first, each linking to its page", async () => {
    const calls = page();
    expect(screen.getByText("Loading…")).toBeInTheDocument();
    await screen.findByText("1 reports");
    const link = screen.getAllByRole("link").find((one) => one.getAttribute("href") === "#/reports/7")!;
    expect(link).toHaveTextContent(/^[45] Jul 2026/);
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

  it("filters by domain and reporter, from the first page again", async () => {
    const calls = page({ "GET /reports": reportPage({ total: 120 }) });
    await screen.findByText("Page 1 of 3");
    await screen.findByRole("option", { name: "example.org" });
    await fireEvent.click(screen.getByRole("button", { name: "Older" }));
    await vi.waitFor(() => expect(asked(calls)).toMatchObject({ page: "2" }));
    await fireEvent.change(screen.getByLabelText("Domain"), { target: { value: "example.org" } });
    await vi.waitFor(() => expect(asked(calls)).toEqual({ domain: "example.org", page: "1", per_page: "50" }));
    await fireEvent.change(screen.getByLabelText("Reporter"), { target: { value: "Yahoo" } });
    await vi.waitFor(() => expect(asked(calls)).toEqual({ domain: "example.org", reporter: "Yahoo", page: "1", per_page: "50" }));
  });

  it("pages through, newer and older", async () => {
    const calls = page({ "GET /reports": reportPage({ total: 120 }) });
    expect(await screen.findByRole("button", { name: "Newer" })).toBeDisabled();
    await fireEvent.click(screen.getByRole("button", { name: "Older" }));
    await fireEvent.click(screen.getByRole("button", { name: "Older" }));
    expect(await screen.findByText("Page 3 of 3")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Older" })).toBeDisabled();
    await fireEvent.click(screen.getByRole("button", { name: "Newer" }));
    await vi.waitFor(() => expect(asked(calls)).toMatchObject({ page: "2" }));
  });

  it("opens on one domain's reports, even one not in the list", async () => {
    const calls = page({ "GET /reports": reportPage({ total: 0, reports: [] }) }, "gone.example");
    expect(await screen.findByText("No reports match.")).toBeInTheDocument();
    expect(screen.getByLabelText("Domain")).toHaveValue("gone.example");
    expect(asked(calls)).toMatchObject({ domain: "gone.example" });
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
    render(Reports, { api: api as Api });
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

  it("says why the reports could not be read", async () => {
    page({ "GET /reports": refuse(500, "boom"), "GET /domains": refuse(500, "boom") });
    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong (boom).");
  });
});
