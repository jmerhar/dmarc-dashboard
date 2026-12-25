/** A fake API for the interface's tests: the real client, over a fetch that answers from a table. */

import type { Authenticator } from "@jmerhar/jigkit/passkeys";
import { vi } from "vitest";
import type { Alert, AlertCounts, DayPoint, DomainData, Fetcher, Me, OverviewData, Report, ReportPage, Sender, Settings } from "./lib/api";
import { Api } from "./lib/api";

/**
 * An answer: a body for 200, or a numeric status with a body (a code for a refusal), or a function.
 * A body whose own `status` is not a number (the mailbox's "ok", say) is a body.
 */
export type Answer = unknown | { status: number; body?: unknown } | ((body: unknown) => unknown);

/** A refusal with the API's code. */
export const refuse = (status: number, detail: string) => ({ status, body: { detail } });

export const ME: Me = { id: 1, name: "Ana", login: "ana" };

/** The settings of an installation with a working mailbox, alerts to a saved URL, and lookups on. */
export function settings(overrides: { mailbox?: Partial<Settings["mailbox"]>; alerts?: Partial<Settings["alerts"]> } = {}): Settings {
  return {
    mailbox: {
      configured: true,
      host: "imap.example.com",
      port: 993,
      security: "tls",
      username: "dmarc@example.com",
      password_set: true,
      password_unreadable: false,
      folders: ["INBOX", "DMARC"],
      search: null,
      after_fetch: "leave",
      after_fetch_folder: null,
      fetch_interval_minutes: 30,
      fetch_since: "2026-07-01",
      status: "ok",
      error: null,
      checked_at: "2026-07-06T14:05:00Z",
      ...overrides.mailbox,
    },
    alerts: {
      notify_url: "ntfy://***@ntfy.example.com/dmarc",
      notify_url_set: true,
      notify_url_unreadable: false,
      notify_resolved: false,
      thresholds: [
        {
          name: "warn_rate",
          label: "DMARC fail rate, in percent",
          value: 25,
          default: 40,
          minimum: 0,
          maximum: 100,
          integer: true,
        },
        {
          name: "min_messages",
          label: "Messages a new failing source must send",
          value: 5,
          default: 5,
          minimum: 1,
          maximum: 100000,
          integer: true,
        },
      ],
      ...overrides.alerts,
    },
    enrichment: {
      geoip_enabled: true,
      rdns_enabled: false,
      attribution: "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0",
    },
  };
}

/** A mailbox that has never been set up. */
export const NO_MAILBOX: Partial<Settings["mailbox"]> = {
  configured: false,
  host: null,
  username: null,
  password_set: false,
  folders: ["INBOX"],
  fetch_since: null,
  status: null,
  checked_at: null,
};

/** A request the fake API answered: its method, its path (decoded), its body and its query. */
export interface Call {
  method: string;
  path: string;
  body: unknown;
  query: Record<string, string>;
}

/** The alert counts with `open` open alerts, all actionable, and one acknowledged. */
export function alertCounts(open: number): AlertCounts {
  return { open, acknowledged: 1, by_kind: { actionable: open, suspicious: 0, operational: 0 } };
}

/**
 * An Api whose requests are answered from `answers`, keyed "METHOD /path" with the path decoded
 * (as the server matches it), and recorded. A string body is sent as it is, as text.
 */
export function fakeApi(answers: Record<string, Answer>) {
  const calls: Call[] = [];
  const fetcher = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const [raw, search = ""] = String(url).replace(/^\/api/, "").split("?");
    const path = decodeURIComponent(raw!);
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    calls.push({ method, path, body, query: Object.fromEntries(new URLSearchParams(search)) });
    let answer = answers[`${method} ${path}`];
    if (typeof answer === "function") answer = (answer as (body: unknown) => unknown)(body);
    if (answer === undefined) return new Response(null, { status: 204 });
    const { status, body: payload } =
      answer && typeof answer === "object" && typeof (answer as { status?: unknown }).status === "number"
        ? (answer as { status: number; body?: unknown })
        : { status: 200, body: answer };
    const text = payload === undefined ? null : typeof payload === "string" ? payload : JSON.stringify(payload);
    return new Response(text, { status });
  });
  return { api: new Api("/api", fetcher as unknown as typeof fetch), calls };
}

/** An authenticator that answers at once, with the given abilities. */
export function fakeAuthenticator(overrides: Partial<Authenticator> = {}): Authenticator {
  return {
    supported: () => true,
    autofill: async () => false,
    builtIn: async () => false,
    register: vi.fn(async () => ({ made: true })),
    authenticate: vi.fn(async () => ({ pressed: true })),
    cancel: vi.fn(),
    ...overrides,
  };
}

/** `n` consecutive days from 1 Jul 2026, each with `messages`, of which `fail` failed. */
export function dayPoints(n: number, messages = 100, fail = 10): DayPoint[] {
  return Array.from({ length: n }, (_, index) => ({
    day: `2026-07-${String(index + 1).padStart(2, "0")}`,
    messages,
    aligned_pass: messages - fail,
    fail,
    quarantine: Math.floor(fail / 2),
    reject: Math.floor(fail / 4),
  }));
}

/** The overview of an installation with two domains, one enforcing and one not. */
export function overviewData(overrides: Partial<OverviewData> = {}): OverviewData {
  return {
    since: "2026-06-06T00:00:00Z",
    until: "2026-07-06T14:05:00Z",
    domains: [
      {
        name: "example.com",
        messages: 12840,
        aligned_pass: 12500,
        fail: 340,
        pass_rate: 12500 / 12840,
        policy: "reject",
        pct: 100,
        policy_status: "enforcing",
        readiness: "ready",
        open_alerts: 0,
        last_report_end: "2026-07-06T00:00:00Z",
        last_report_day: "2026-07-05",
        days: dayPoints(5),
      },
      {
        name: "example.org",
        messages: 0,
        aligned_pass: 0,
        fail: 0,
        pass_rate: null,
        policy: "quarantine",
        pct: 50,
        policy_status: "partial",
        readiness: "not_yet",
        open_alerts: 2,
        last_report_end: null,
        last_report_day: null,
        days: [],
      },
    ],
    ignored_domains: [],
    alerts: { actionable: 2, suspicious: 1, operational: 0 },
    reports: 42,
    messages: 12840,
    aligned_pass: 12500,
    ...overrides,
  };
}

/** A sender as the inventory lists it. */
export function sender(overrides: Partial<Sender> = {}): Sender {
  return {
    key: "esp:brevo",
    name: "Brevo",
    guessed_name: "Brevo",
    kind: "esp",
    via: "DKIM domain sendinblue.com",
    label_name: null,
    legitimate: null,
    messages: 1000,
    aligned_pass: 950,
    pass_rate: 0.95,
    dkim_aligned: 950,
    dkim_authenticated: 1000,
    spf_aligned: 0,
    spf_authenticated: 1000,
    unauthenticated: 0,
    dkim_signatures: [],
    spf_domains: ["sendinblue.com"],
    envelope_domains: [],
    header_from_domains: ["example.com"],
    domains: ["example.com"],
    countries: ["FR", "DE", "NL", "US"],
    asns: [64496],
    sources: 4,
    first_seen: "2026-07-01T00:00:00Z",
    last_seen: "2026-07-05T00:00:00Z",
    advice: [{ code: "spf_unaligned", message: "SPF passes for sendinblue.com, not the domain.", params: {} }],
    ...overrides,
  } as Sender;
}

/** An alert as the API lists it. */
export function alert(overrides: Partial<Alert> = {}): Alert {
  return {
    id: 1,
    kind: "actionable",
    code: "not_enforcing",
    domain: "example.com",
    title: "example.com does not enforce its policy",
    details: {},
    status: "open",
    first_seen: "2026-07-01T08:00:00Z",
    last_seen: "2026-07-06T08:00:00Z",
    resolved_at: null,
    notified_at: null,
    ...overrides,
  };
}

const policy = { p: "quarantine", sp: "quarantine", np: "quarantine", pct: 100, adkim: "r", aspf: "r" };

/** Everything about example.com, with something in every section. */
export function domainData(overrides: Partial<DomainData> = {}): DomainData {
  const days = dayPoints(5);
  return {
    name: "example.com",
    ignored: false,
    since: "2026-06-06T00:00:00Z",
    until: "2026-07-06T14:05:00Z",
    last_report_day: "2026-07-05",
    core: {
      actionable: true,
      aligned_blocked_messages: 0,
      auth_error_messages: 0,
      spoofing_messages: 12,
      failing_subnet_count: 1,
      countries: [],
      domains: [],
      failing_subnets: [],
      unaligned: [],
      flags: [
        { category: "info", severity: "info", code: "few_reports", message: "Only a few reports so far.", domain: "example.com", params: {} },
        { category: "policy", severity: "actionable", code: "partial", message: "The policy quarantines.", domain: "example.com", params: {} },
      ],
      overview: { domains: ["example.com"], first_begin: null, last_begin: null, messages: 500, records: 9, reporters: [{ org_name: "google.com", reports: 5 }], reports: 5 },
      totals: { messages: 500, aligned_pass: 450, fail: 50, fail_percent: 10, dispositions: { none: 480, quarantine: 20 } },
      policies: [{ ...policy, domain: "example.com", domain_id: 1, reporter: "google.com", seen_at: "2026-07-05T00:00:00Z", status: "partial" }],
      policy_history: [
        {
          domain: "example.com",
          domain_id: 1,
          changed: true,
          changes: [
            { ...policy, p: "none", since: "2026-06-01T00:00:00Z", reporter: "google.com", signature: "a" },
            { ...policy, since: "2026-06-20T00:00:00Z", reporter: "google.com", signature: "b" },
          ],
        },
      ],
    },
    days,
    senders: [sender(), sender({ key: "net:192.0.2.0/24", name: "Mine", guessed_name: "192.0.2.0/24", label_name: "Mine", legitimate: true, kind: "unknown", pass_rate: null, messages: 0, countries: [], advice: [] })],
    forwarding: {
      failing_messages: 50,
      forwarded_messages: 20,
      categories: [
        { category: "known_forwarder", forwarding: true, messages: 20, records: 2, sources: 1 },
        { category: "spoofing", forwarding: false, messages: 30, records: 3, sources: 2 },
      ],
      domains: [],
      sources: [{ category: "known_forwarder", domain: "example.com", domain_id: 1, messages: 20, sender_key: "forwarder:google", sender_name: "Forwarded by Google", source_ip: "209.85.0.1" }],
    },
    readiness: {
      domain: "example.com",
      domain_id: 1,
      since: "2026-06-06T00:00:00Z",
      until: "2026-07-06T14:05:00Z",
      policy,
      messages: 500,
      legitimate_messages: 460,
      legitimate_aligned: 450,
      legitimate_rate: 450 / 460,
      verdict: "almost",
      reasons: [{ code: "failing_senders", message: "Brevo still fails sometimes.", params: {} }],
      steps: [
        { change: "p=reject", legitimate_messages: 10, other_messages: 40, legitimate_senders: ["Brevo"] },
        { change: "adkim=s", legitimate_messages: 0, other_messages: 0, legitimate_senders: [] },
      ],
      failing_senders: [{ key: "esp:brevo", name: "Brevo", messages: 1000, failing: 50 }],
    },
    coverage: {
      domain: "example.com",
      domain_id: 1,
      reporters: [
        {
          org_name: "google.com",
          reports: 30,
          messages: 400,
          first_begin: "2026-06-06T00:00:00Z",
          last_begin: "2026-07-05T00:00:00Z",
          last_end: "2026-07-06T00:00:00Z",
          daily: true,
          regularity: 0.9,
          gaps: [
            { first: "2026-06-10", last: "2026-06-12", days: 3 },
            { first: "2026-06-20", last: "2026-06-20", days: 1 },
          ],
          overlaps: [{ report_id: "1", other_report_id: "2", begin: "2026-06-01T00:00:00Z", end: "2026-06-02T00:00:00Z", same_range: true }],
        },
        {
          org_name: "Yahoo",
          reports: 2,
          messages: 100,
          first_begin: "2026-06-06T00:00:00Z",
          last_begin: "2026-07-01T00:00:00Z",
          last_end: "2026-07-02T00:00:00Z",
          daily: false,
          regularity: 0.1,
          gaps: [],
          overlaps: [],
        },
      ],
    },
    subdomains: [{ domain: "example.com", domain_id: 1, header_from: "news.example.com", messages: 50, aligned_pass: 45, pass_rate: 0.9, sp: "quarantine", np: "quarantine" }],
    selectors: [
      { domain: "example.com", domain_id: 1, selector: "s1", signing_domain: "example.com", messages: 300, passed: 299, senders: ["Brevo"], first_seen: "2026-06-06T00:00:00Z", last_seen: "2026-07-05T00:00:00Z" },
      { domain: "example.com", domain_id: 1, selector: null, signing_domain: "example.net", messages: 0, passed: 0, senders: [], first_seen: "2026-06-06T00:00:00Z", last_seen: "2026-06-06T00:00:00Z" },
    ],
    failing_subnets: [
      { subnet: "198.51.100.0/24", representative_ip: "198.51.100.7", country: "NL", asn: 64500, as_org: "Example Transit", sources: 2, messages: 30 },
      { subnet: "203.0.113.0/24", representative_ip: "203.0.113.9", country: null, asn: null, as_org: null, sources: 1, messages: 3 },
    ],
    countries: [
      { country: "NL", ranges: 1, messages: 30 },
      { country: null, ranges: 1, messages: 3 },
    ],
    dns: {
      checked_at: "2026-07-06T06:00:00Z",
      result: {
        domain: "example.com",
        dmarc_record: "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com",
        dmarc_inherited_from: null,
        spf_record: "v=spf1 include:spf.brevo.com ~all",
        spf_lookups: 3,
        dkim: { s1: "v=DKIM1; k=rsa; p=MIIB", old: null },
        mx: ["mx1.example.com", "mx2.example.com"],
        mta_sts: null,
        tls_rpt: "v=TLSRPTv1; rua=mailto:tls@example.com",
        findings: [
          { code: "no_mta_sts", severity: "info", message: "No MTA-STS policy.", detail: null },
          { code: "spf_softfail", severity: "warning", message: "SPF ends in ~all.", detail: null },
          { code: "dmarc_weak", severity: "problem", message: "The policy does not reject.", detail: null },
        ],
        failed_checks: ["spf", "mail"],
        carried: { spf: "2026-12-03T12:00:00Z" },
      },
      changes: [{ code: "spf_changed", severity: "info", message: "The SPF record changed.", detail: null }],
    },
    mismatch: {
      domain: "example.com",
      domain_id: 1,
      mismatch: true,
      differences: [{ field: "p", published: "reject", reported: "quarantine" }],
      published: { ...policy, p: "reject" },
      reported: policy,
      reported_at: "2026-07-05T00:00:00Z",
      reporter: "google.com",
      stale_reporters: ["Yahoo"],
    },
    alerts: [alert(), alert({ id: 2, kind: "suspicious", status: "acknowledged", title: "New failing source" })],
    ...overrides,
  };
}

/** The first page of the reports, with one report. */
export function reportPage(overrides: Partial<ReportPage> = {}): ReportPage {
  return {
    total: 1,
    page: 1,
    per_page: 50,
    reporters: ["google.com", "Yahoo"],
    reports: [
      {
        id: 7,
        domain: "example.com",
        org_name: "google.com",
        report_id: "123",
        begin: "2026-07-05T00:00:00Z",
        end: "2026-07-05T23:59:59Z",
        records: 2,
        messages: 1200,
        aligned_pass: 1100,
        p: "reject",
        source: "imap",
        imported_at: "2026-07-06T08:00:00Z",
      },
      {
        id: 8,
        domain: "example.org",
        org_name: "Yahoo",
        report_id: "124",
        begin: "2026-07-04T00:00:00Z",
        end: "2026-07-04T23:59:59Z",
        records: 0,
        messages: 0,
        aligned_pass: 0,
        p: null,
        source: "import",
        imported_at: "2026-07-06T08:00:00Z",
      },
    ],
    ...overrides,
  };
}

/** One report with a passing and a failing record. */
export function report(overrides: Partial<Report> = {}): Report {
  return {
    id: 7,
    domain: "example.com",
    org_name: "google.com",
    org_email: "noreply-dmarc-support@google.com",
    extra_contact_info: "https://support.google.com",
    report_id: "123",
    version: "1.0",
    begin: "2026-07-05T00:00:00Z",
    end: "2026-07-05T23:59:59Z",
    records: 2,
    messages: 1200,
    aligned_pass: 1100,
    errors: ["One record was cut short."],
    p: "reject",
    sp: null,
    np: null,
    pct: 100,
    adkim: "r",
    aspf: "r",
    fo: null,
    testing: null,
    discovery_method: null,
    source: "imap",
    imported_at: "2026-07-06T08:00:00Z",
    file_name: "google.com!example.com!1.xml.gz",
    record_rows: [
      {
        source_ip: "192.0.2.1",
        count: 1100,
        disposition: "none",
        dkim: "pass",
        spf: "fail",
        header_from: "example.com",
        envelope_from: "bounce.example.com",
        envelope_to: "example.net",
        reasons: [],
        auth_results: [
          { kind: "dkim", domain: "example.com", result: "pass", selector: "s1", scope: null, human_result: "good" },
          { kind: "spf", domain: null, result: "fail", selector: null, scope: "mfrom", human_result: null },
        ],
      },
      {
        source_ip: "198.51.100.7",
        count: 100,
        disposition: "reject",
        dkim: null,
        spf: null,
        header_from: null,
        envelope_from: null,
        envelope_to: null,
        reasons: [{ type: "local_policy", comment: "blocked" }, { type: "forwarded" }],
        auth_results: [],
      },
    ],
    ...overrides,
  };
}

/** The fetcher of a working installation, with a run, messages and a folder. */
export function fetcherData(overrides: Partial<Fetcher> = {}): Fetcher {
  return {
    configured: true,
    password_unreadable: false,
    mail_status: "ok",
    mail_error: null,
    mail_checked_at: "2026-07-06T14:05:00Z",
    fetch_interval_minutes: 30,
    pending: [],
    runs: [
      { id: 2, started_at: "2026-07-06T14:00:00Z", finished_at: "2026-07-06T14:01:00Z", trigger: "schedule", status: "ok", messages: 3, reports_new: 2, reports_duplicate: 1, failures: 0, error: null },
      { id: 1, started_at: "2026-07-06T13:30:00Z", finished_at: null, trigger: "request", status: "failed", messages: 0, reports_new: 0, reports_duplicate: 0, failures: 1, error: "Timed out" },
    ],
    messages: [
      { folder: "INBOX", uid: 10, subject: "Report domain: example.com", outcome: "imported", reports: 1, detail: null, seen_at: "2026-07-06T14:00:30Z" },
      { folder: "INBOX", uid: 11, subject: null, outcome: "failed", reports: 0, detail: "Not a report", seen_at: "2026-07-06T14:00:40Z" },
    ],
    folders: [{ folder: "INBOX", last_uid: 11, updated_at: "2026-07-06T14:01:00Z" }],
    ...overrides,
  };
}
