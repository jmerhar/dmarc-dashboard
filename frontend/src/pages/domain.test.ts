import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { REFRESH_MS } from "../lib/live";
import { domainData, fakeApi, refuse, type Answer } from "../testing";
import Domain from "./Domain.svelte";

afterEach(() => {
  localStorage.clear();
  vi.useRealTimers();
});

function page(answers: Record<string, Answer> = {}, name = "example.com") {
  const { api, calls } = fakeApi({ [`GET /domains/${name}`]: domainData(), ...answers });
  render(Domain, { api, name });
  return calls;
}

const region = (name: string) => within(screen.getByRole("region", { name: new RegExp(`^${name}`) }));

describe("Domain", () => {
  it("leads with the policy, readiness, headline figures and the daily chart", async () => {
    const calls = page();
    expect(screen.getByRole("heading", { level: 1, name: "example.com" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Overview" })).toHaveAttribute("href", "#/");
    expect(await screen.findByText("Partly enforcing")).toBeInTheDocument();
    expect(screen.getAllByText("Almost ready")[0]).toBeInTheDocument();
    expect(screen.getByText("p=quarantine sp=quarantine pct=100")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Its reports" })).toHaveAttribute("href", "#/reports?domain=example.com");
    expect(screen.getByText("90.0%", { selector: ".kpi-value" })).toBeInTheDocument();
    expect(screen.getByText("12 with nothing authenticated")).toBeInTheDocument();
    expect(screen.getByText("from 1 reporter")).toBeInTheDocument();
    expect(region("Messages per day").getByRole("img", { name: /^Daily messages for example\.com/ })).toBeInTheDocument();
    expect(calls[0]).toMatchObject({ path: "/domains/example.com", query: { days: "30" } });
  });

  it("lists the open alerts and the findings, worst first", async () => {
    page();
    await screen.findByText("Partly enforcing");
    const findings = region("Findings");
    expect(findings.getByText("4")).toBeInTheDocument();
    expect(findings.getByRole("link", { name: "example.com does not enforce its policy" })).toHaveAttribute("href", "#/alerts");
    expect(findings.getByText(/Acknowledged/)).toBeInTheDocument();
    const items = findings.getAllByRole("listitem").map((item) => item.textContent);
    expect(items.slice(2)).toEqual([expect.stringContaining("The policy quarantines."), expect.stringContaining("Only a few reports so far.")]);
  });

  it("says when there is nothing to look at", async () => {
    const data = domainData();
    page({ "GET /domains/example.com": { ...data, alerts: [], core: { ...data.core, flags: [] } } });
    expect(await screen.findByText(/Nothing to look at/)).toBeInTheDocument();
  });

  it("shows what each stricter policy would block", async () => {
    page();
    await screen.findByText("Partly enforcing");
    const readiness = region("Enforcement readiness");
    expect(readiness.getByText(/97\.8% of the domain's own mail passed DMARC \(450 of 460 messages\)/)).toBeInTheDocument();
    expect(readiness.getByText("Brevo still fails sometimes.")).toBeInTheDocument();
    const step = readiness.getByRole("rowheader", { name: "p=reject" }).closest("tr")!;
    expect(step).toHaveTextContent("p=reject1040Brevo");
    expect(readiness.getByRole("rowheader", { name: "adkim=s" }).closest("tr")).toHaveTextContent("adkim=s00–");
    expect(readiness.getByText("Brevo: 50 of 1,000 messages failed")).toBeInTheDocument();
  });

  it("shows where failing mail came from, crediting DB-IP, and how much was forwarded", async () => {
    page();
    await screen.findByText("Partly enforcing");
    const sources = region("Failing sources");
    expect(sources.getByRole("rowheader", { name: /198\.51\.100\.0\/24/ }).closest("tr")).toHaveTextContent("NetherlandsAS64500 Example Transit230");
    expect(sources.getByRole("rowheader", { name: /203\.0\.113\.0\/24/ }).closest("tr")).toHaveTextContent("UnknownUnknown13");
    expect(sources.getByRole("rowheader", { name: "Unknown" })).toBeInTheDocument();
    expect(sources.getByRole("link", { name: "IP geolocation by DB-IP" })).toHaveAttribute("href", "https://db-ip.com");
    const forwarding = region("Forwarding");
    expect(forwarding.getByText(/20 of 50 failing messages \(40\.0%\) look forwarded/)).toBeInTheDocument();
    expect(forwarding.getByText("forwarding")).toBeInTheDocument();
    expect(forwarding.getByRole("rowheader", { name: "209.85.0.1" }).closest("tr")).toHaveTextContent("Forwarded by Google");
  });

  it("shows the DNS records and findings by severity, and asks for a check", async () => {
    const calls = page({ "POST /fetcher/requests": { status: 202, body: null } });
    await screen.findByText("Partly enforcing");
    const dns = region("DNS");
    expect(dns.getByText(/^Checked [67] Jul 2026/)).toBeInTheDocument();
    const findings = dns.getAllByRole("listitem").map((item) => item.textContent?.trim());
    expect(findings.slice(0, 3)).toEqual([
      expect.stringMatching(/Problem.*does not reject/),
      expect.stringMatching(/Warning.*~all/),
      expect.stringMatching(/Info.*MTA-STS/),
    ]);
    expect(dns.getByText("v=spf1 include:spf.brevo.com ~all")).toBeInTheDocument();
    expect(dns.getByText("3 of 10 DNS lookups")).toBeInTheDocument();
    expect(dns.getByText("v=DKIM1; k=rsa; p=MIIB")).toBeInTheDocument();
    expect(dns.getByText("mx2.example.com")).toBeInTheDocument();
    expect(dns.getByText("The SPF lookup failed at the last check; showing what was found on 3 Dec 2026.")).toBeInTheDocument();
    expect(
      dns.getByText("The MX, MTA-STS and TLS-RPT lookups failed at the last check, so what it would show is not known yet."),
    ).toBeInTheDocument();
    expect(dns.getByText("The SPF record changed.")).toBeInTheDocument();
    await fireEvent.click(dns.getByRole("button", { name: "Check DNS now" }));
    expect(await dns.findByRole("status")).toHaveTextContent(/check DNS/);
    expect(calls.find((call) => call.method === "POST")!.body).toEqual({ kind: "dns" });
  });

  it("says when DNS was never checked, or found nothing", async () => {
    page({ "GET /domains/example.com": domainData({ dns: null }) });
    expect(await screen.findByText("Not checked yet.")).toBeInTheDocument();
    document.body.innerHTML = "";

    const data = domainData();
    const result = {
      domain: "example.com",
      dmarc_record: null,
      dmarc_inherited_from: "example.net",
      spf_record: null,
      spf_lookups: null,
      dkim: {},
      mx: [],
      mta_sts: null,
      tls_rpt: null,
      findings: [],
      failed_checks: [],
    };
    page({ "GET /domains/example.com": { ...data, dns: { ...data.dns!, result, changes: [] } } });
    expect(await screen.findByText("No findings: the records look right.")).toBeInTheDocument();
    expect(screen.getByText("inherited from example.net")).toBeInTheDocument();
    expect(screen.queryByText(/failed at the last check/)).not.toBeInTheDocument();
  });

  it("shows the policy's history and a mismatch with what is published", async () => {
    page();
    await screen.findByText("Partly enforcing");
    const policy = region("Policy");
    expect(policy.getByText("Reporters apply a different policy than the one published.")).toBeInTheDocument();
    expect(policy.getByText("Still on the old policy: Yahoo")).toBeInTheDocument();
    expect(policy.getByText("p=reject sp=quarantine np=quarantine pct=100 adkim=r aspf=r")).toBeInTheDocument();
    expect(policy.getByText(/^by google\.com, [45] Jul 2026/)).toBeInTheDocument();
    expect(policy.getAllByRole("row")).toHaveLength(3);
  });

  it("says when no policy was seen", async () => {
    const data = domainData();
    page({ "GET /domains/example.com": { ...data, mismatch: null, core: { ...data.core, policy_history: [], policies: [] } } });
    expect(await screen.findByText("No policy seen in this period.")).toBeInTheDocument();
    expect(screen.getByText("No policy seen")).toBeInTheDocument();
  });

  it("shows a published policy without a reported one", async () => {
    const data = domainData();
    page({
      "GET /domains/example.com": {
        ...data,
        mismatch: { ...data.mismatch!, mismatch: false, reported: null, reporter: null, reported_at: null },
        core: { ...data.core, policy_history: [] },
      },
    });
    expect(await screen.findByText("Published")).toBeInTheDocument();
    expect(screen.queryByText("Reported")).not.toBeInTheDocument();
  });

  it("shows each reporter's coverage, the DKIM selectors and the subdomains", async () => {
    page();
    await screen.findByText("Partly enforcing");
    const coverage = region("Reporter coverage");
    const google = coverage.getByRole("rowheader", { name: /google\.com/ }).closest("tr")!;
    expect(google).toHaveTextContent("daily");
    expect(google).toHaveTextContent("90.0%");
    expect(google).toHaveTextContent("10–12 Jun 2026 (3 days)");
    expect(google).toHaveTextContent("20 Jun 2026 (1 day)");
    expect(google).toHaveTextContent("1 overlapping report");
    expect(google).not.toHaveTextContent("1 overlapping reports");
    expect(google).toHaveTextContent(/report5 Jul 2026$/);
    expect(coverage.getByRole("rowheader", { name: "Yahoo" }).closest("tr")).toHaveTextContent("–");

    const selectors = region("DKIM selectors");
    expect(selectors.getByRole("rowheader", { name: "s1" }).closest("tr")).toHaveTextContent("99.7%");
    expect(selectors.getByRole("rowheader", { name: "(none)" }).closest("tr")).toHaveTextContent("–");

    const subdomains = region("Subdomains");
    expect(subdomains.getByRole("rowheader", { name: "news.example.com" }).closest("tr")).toHaveTextContent("sp=quarantine np=quarantine");
  });

  it("says when the sections have nothing", async () => {
    const data = domainData();
    page({
      "GET /domains/example.com": {
        ...data,
        days: [],
        senders: [],
        readiness: null,
        coverage: null,
        selectors: [],
        subdomains: [],
        failing_subnets: [],
        countries: [],
        forwarding: { ...data.forwarding, failing_messages: 0, forwarded_messages: 0, categories: [], sources: [] },
      },
    });
    expect(await screen.findByText("No mail in this period to judge by.")).toBeInTheDocument();
    expect(screen.getByText("No reports in this period.")).toBeInTheDocument();
    expect(screen.getByText("No DKIM signatures in this period.")).toBeInTheDocument();
    expect(screen.getByText("No failing mail from any address range in this period.")).toBeInTheDocument();
    expect(screen.getByText("No failing mail in this period.")).toBeInTheDocument();
    expect(screen.getAllByText("No mail in this period.")).toHaveLength(3);
  });

  it("leaves out readiness steps and reasons it does not have", async () => {
    const data = domainData();
    page({ "GET /domains/example.com": { ...data, readiness: { ...data.readiness!, steps: [], reasons: [], failing_senders: [] }, forwarding: { ...data.forwarding, sources: [] } } });
    expect(await screen.findByText(/of the domain's own mail passed/)).toBeInTheDocument();
    expect(screen.queryByText("Own senders with failing mail")).not.toBeInTheDocument();
    expect(screen.queryByText("Busiest sources")).not.toBeInTheDocument();
  });

  it("reloads after a sender is labelled", async () => {
    const calls = page({ "PUT /senders": { key: "esp:brevo", name: null, legitimate: true } });
    await screen.findByText("Partly enforcing");
    await fireEvent.click(screen.getByRole("button", { name: "Label Brevo" }));
    await fireEvent.change(screen.getByLabelText("Its mail is"), { target: { value: "yes" } });
    await fireEvent.submit(screen.getByRole("button", { name: "Save" }).closest("form")!);
    await vi.waitFor(() => expect(calls.filter((call) => call.path === "/domains/example.com")).toHaveLength(2));
  });

  it("changes the period, and refreshes every minute", async () => {
    vi.useFakeTimers();
    const calls = page();
    await vi.advanceTimersByTimeAsync(0);
    await fireEvent.click(screen.getByRole("button", { name: "7 days" }));
    await vi.advanceTimersByTimeAsync(0);
    expect(calls.at(-1)!.query).toEqual({ days: "7" });
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(calls).toHaveLength(3);
  });

  it("ignores an answer for a period no longer chosen", async () => {
    let answerSlowly: (value: unknown) => void = () => undefined;
    const { api } = fakeApi({});
    vi.spyOn(api, "domain").mockImplementation(async (_name, days) => {
      if (days === 30) return (await new Promise<unknown>((resolve) => (answerSlowly = resolve))) as ReturnType<typeof domainData>;
      return domainData();
    });
    render(Domain, { api, name: "example.com" });
    await fireEvent.click(screen.getByRole("button", { name: "7 days" }));
    await screen.findByText("Partly enforcing");
    answerSlowly(domainData({ readiness: null }));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(screen.getAllByText("Almost ready")[0]).toBeInTheDocument();
  });

  it("says when the domain is unknown, or could not be read", async () => {
    page({ "GET /domains/nowhere.example": refuse(404, "not_found") }, "nowhere.example");
    expect(await screen.findByRole("alert")).toHaveTextContent("No reports have arrived for nowhere.example.");
    document.body.innerHTML = "";

    page({ "GET /domains/example.com": refuse(500, "boom") });
    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong (boom).");
  });

  it("ignores the domain after a confirmation, or not", async () => {
    let ignored = false;
    const calls = page({
      "GET /domains/example.com": () => domainData({ ignored }),
      "PUT /domains/example.com": (body: unknown) => {
        ignored = (body as { ignored: boolean }).ignored;
        return { name: "example.com", ignored };
      },
    });
    await fireEvent.click(await screen.findByRole("button", { name: "Ignore this domain" }));
    expect(screen.getByText(/Its open alerts resolve/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await fireEvent.click(screen.getByRole("button", { name: "Ignore this domain" }));
    await fireEvent.click(screen.getByRole("button", { name: "Ignore example.com" }));
    expect(await screen.findByText("This domain is ignored.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Ignore this domain" })).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Follow it again" }));
    await vi.waitFor(() => expect(screen.queryByText("This domain is ignored.")).not.toBeInTheDocument());
    expect(calls.filter((call) => call.method === "PUT").map((call) => call.body)).toEqual([{ ignored: true }, { ignored: false }]);
  });

  it("says why the domain could not be ignored", async () => {
    page({ "PUT /domains/example.com": refuse(500, "boom") });
    await fireEvent.click(await screen.findByRole("button", { name: "Ignore this domain" }));
    await fireEvent.click(screen.getByRole("button", { name: "Ignore example.com" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong (boom).");
  });

  it("shows rows that share what other rows are told apart by", async () => {
    const data = domainData();
    const [source] = data.forwarding.sources;
    const [first, second] = data.core.policy_history[0]!.changes;
    const at = "2026-07-06T00:00:00Z";
    const [brevo] = data.senders;
    const advice = { code: "spf_only", message: "SPF aligns but no DKIM signature aligns.", params: {} };
    const [selector] = data.selectors;
    page({
      "GET /domains/example.com": {
        ...data,
        forwarding: { ...data.forwarding, sources: [source!, { ...source!, sender_key: "forwarder:microsoft", sender_name: "Forwarded by Microsoft" }] },
        core: {
          ...data.core,
          policy_history: [
            { ...data.core.policy_history[0]!, changes: [{ ...first!, since: at, signature: "x" }, { ...second!, since: at, signature: "y" }, { ...first!, since: at, signature: "x" }] },
          ],
        },
        senders: [{ ...brevo!, advice: [advice, { ...advice, message: "SPF aligns for news.example.com but no DKIM signature does." }] }],
        selectors: [{ ...selector!, selector: null }, { ...selector!, selector: "null" }],
        dns: { ...data.dns!, result: { ...data.dns!.result!, mx: ["mx.example.com", "mx.example.com"] } },
      },
    });
    await screen.findByText("Partly enforcing");
    expect(region("Forwarding").getByText("Forwarded by Microsoft")).toBeInTheDocument();
    expect(region("Policy").getAllByRole("rowheader")).toHaveLength(3);
    expect(region("Senders").getByText("SPF aligns for news.example.com but no DKIM signature does.")).toBeInTheDocument();
    expect(region("DKIM selectors").getAllByRole("rowheader")).toHaveLength(2);
    expect(region("DNS").getAllByText("mx.example.com")).toHaveLength(2);
  });

  it("reads each section's count after its name", async () => {
    page();
    expect(await screen.findByRole("heading", { name: "Senders, 2" })).toBeInTheDocument();
  });

  it("shows the policy's pct when it applies to only part of the mail", async () => {
    const data = domainData();
    page({ "GET /domains/example.com": { ...data, core: { ...data.core, policies: [{ ...data.core.policies[0]!, status: "enforcing", pct: 25 }] } } });
    expect(await screen.findByText("Enforcing pct=25")).toBeInTheDocument();
  });

  it("lets a late failure change nothing, and stays refreshing until the latest answer", async () => {
    const { api } = fakeApi({});
    let fail30: (reason: unknown) => void = () => undefined;
    let answer90: (value: unknown) => void = () => undefined;
    vi.spyOn(api, "domain").mockImplementation(async (_name, days) => {
      if (days === 30) return await new Promise<never>((_, reject) => (fail30 = reject));
      if (days === 90) return (await new Promise<unknown>((resolve) => (answer90 = resolve))) as ReturnType<typeof domainData>;
      return domainData();
    });
    render(Domain, { api, name: "example.com" });
    await fireEvent.click(screen.getByRole("button", { name: "7 days" }));
    await screen.findByText("Partly enforcing");
    await fireEvent.click(screen.getByRole("button", { name: "90 days" }));
    fail30(new Error("late"));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(document.querySelector(".refreshing")).not.toBeNull();
    answer90(domainData());
    await vi.waitFor(() => expect(document.querySelector(".refreshing")).toBeNull());
  });

  it("shows the domain again once reports for it arrive", async () => {
    vi.useFakeTimers();
    let known = false;
    page({ "GET /domains/new.example": () => (known ? domainData({ name: "new.example" }) : refuse(404, "not_found")) }, "new.example");
    await vi.advanceTimersByTimeAsync(0);
    expect(screen.getByRole("alert")).toHaveTextContent("No reports have arrived for new.example.");
    known = true;
    await vi.advanceTimersByTimeAsync(REFRESH_MS);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.getByText("Partly enforcing")).toBeInTheDocument();
  });
});
