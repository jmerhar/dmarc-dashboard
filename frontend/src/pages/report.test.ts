import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { describe, expect, it } from "vitest";
import { fakeApi, refuse, report, type Answer } from "../testing";
import Report from "./Report.svelte";

function page(answers: Record<string, Answer> = {}) {
  const { api, calls } = fakeApi({ "GET /reports/7": report(), ...answers });
  render(Report, { api, id: 7 });
  return calls;
}

describe("Report", () => {
  it("shows who sent it, for when, and the policy the receiver saw", async () => {
    page();
    expect(screen.getByText("Loading…")).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "google.com on example.com" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Reports" })).toHaveAttribute("href", "#/reports");
    expect(screen.getByRole("link", { name: "example.com" })).toHaveAttribute("href", "#/domains/example.com");
    expect(screen.getByText("noreply-dmarc-support@google.com")).toBeInTheDocument();
    expect(screen.getByText("https://support.google.com")).toBeInTheDocument();
    expect(screen.getByText("1,200, 91.7% passed DMARC")).toBeInTheDocument();
    expect(screen.getByText("Period").nextElementSibling).toHaveTextContent(/^5 Jul 2026$/);
    expect(screen.getByText("One record was cut short.")).toBeInTheDocument();
    const policy = within(screen.getByRole("region", { name: "The policy the receiver saw" }));
    expect(policy.getByText("p").nextElementSibling).toHaveTextContent("reject");
    expect(policy.getByText("sp").nextElementSibling).toHaveTextContent("–");
  });

  it("lists every record with its authentication results", async () => {
    page();
    const records = within(await screen.findByRole("region", { name: /^Records/ }));
    const first = records.getByRole("rowheader", { name: "192.0.2.1" }).closest("tr")!;
    expect(first).toHaveTextContent("1,100");
    expect(first).toHaveTextContent("envelope bounce.example.com");
    expect(first).toHaveTextContent("to example.net");
    expect(first).toHaveTextContent("DKIM example.com s=s1: pass (good)");
    expect(first).toHaveTextContent("SPF – mfrom: fail");
    const second = records.getByRole("rowheader", { name: "198.51.100.7" }).closest("tr")!;
    expect(second).toHaveTextContent("reject local_policy: blockedforwarded");
  });

  it("shows the XML on the page, hides it again, and downloads the file", async () => {
    const calls = page({ "GET /reports/7/xml": "<feedback><x/></feedback>" });
    await screen.findByRole("heading", { name: "google.com on example.com" });
    const download = screen.getByRole("link", { name: "Download the file" });
    expect(download).toHaveAttribute("href", "/api/reports/7/file");
    expect(download).toHaveAttribute("download", "google.com!example.com!1.xml.gz");
    await fireEvent.click(screen.getByRole("button", { name: "View the XML" }));
    expect(await screen.findByLabelText("The report's XML")).toHaveTextContent("<feedback><x/></feedback>");
    await fireEvent.click(screen.getByRole("button", { name: "Hide the XML" }));
    expect(screen.queryByLabelText("The report's XML")).not.toBeInTheDocument();
    expect(calls.filter((call) => call.path === "/reports/7/xml")).toHaveLength(1);
  });

  it("says why the XML could not be shown", async () => {
    page({ "GET /reports/7/xml": refuse(404, "file_missing") });
    await fireEvent.click(await screen.findByRole("button", { name: "View the XML" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The report's file is no longer in the archive.");
  });

  it("shows a report without contact details or errors plainly", async () => {
    page({ "GET /reports/7": report({ org_email: null, extra_contact_info: null, errors: [], messages: 0, aligned_pass: 0 }) });
    expect(await screen.findByText("0, – passed DMARC")).toBeInTheDocument();
    expect(screen.queryByText("Contact")).not.toBeInTheDocument();
  });

  it("says why the report could not be read", async () => {
    page({ "GET /reports/7": refuse(404, "not_found") });
    expect(await screen.findByRole("alert")).toHaveTextContent("That is no longer here.");
  });

  it("writes a report of several days as the run of UTC days it covers", async () => {
    page({ "GET /reports/7": report({ begin: "2026-07-05T00:00:00Z", end: "2026-07-07T00:00:00Z" }) });
    await screen.findByRole("heading", { name: "google.com on example.com" });
    expect(screen.getByText("Period").nextElementSibling).toHaveTextContent(/^5–6 Jul 2026$/);
  });

  it("names its records' heading with the count after a comma", async () => {
    page();
    expect(await screen.findByRole("heading", { name: "Records, 2" })).toBeInTheDocument();
  });
});
