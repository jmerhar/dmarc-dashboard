import { describe, expect, it, vi } from "vitest";
import { fakeApi } from "../testing";
import { Api, ApiError } from "./api";

describe("Api", () => {
  it("names each endpoint the interface uses", async () => {
    const { api, calls } = fakeApi({});
    const mailbox = { host: "h", port: 993, security: "tls", username: "u", after_fetch: "leave", fetch_interval_minutes: 30 } as const;
    await api.setupState();
    await api.setUp({ name: "A", login: "a", password: "p" });
    await api.logIn("a", "p");
    await api.logOut();
    await api.me();
    await api.updateAccount({ name: "A" });
    await api.changePassword("old", "new");
    await api.passkeys();
    await api.passkeyOptions();
    await api.addPasskey("Phone", { id: "c" });
    await api.removePasskey(3);
    await api.passkeyLoginOptions();
    await api.passkeyLogIn({ id: "c" });
    await api.settings();
    await api.saveMailbox(mailbox);
    await api.testMailbox(mailbox);
    await api.saveAlerts({ notify_resolved: false });
    await api.testAlerts(null);
    await api.saveEnrichment({ geoip_enabled: true, rdns_enabled: false });

    expect(calls.map((call) => `${call.method} ${call.path}`)).toEqual([
      "GET /setup",
      "POST /setup",
      "POST /auth/login",
      "POST /auth/logout",
      "GET /auth/me",
      "PUT /account",
      "PUT /account/password",
      "GET /auth/passkeys",
      "POST /auth/passkeys/options",
      "POST /auth/passkeys",
      "DELETE /auth/passkeys/3",
      "POST /auth/passkey-login/options",
      "POST /auth/passkey-login",
      "GET /settings",
      "PUT /settings/mailbox",
      "POST /settings/mailbox/test",
      "PUT /settings/alerts",
      "POST /settings/alerts/test",
      "PUT /settings/enrichment",
    ]);
    expect(calls[6]!.body).toEqual({ current: "old", new: "new" });
    expect(calls[17]!.body).toEqual({ notify_url: null });
  });

  it("reads FastAPI's validation errors as one sentence", async () => {
    const { api } = fakeApi({
      "PUT /settings/mailbox": { status: 422, body: { detail: [{ loc: ["body", "port"], msg: "Input should be less than or equal to 65535" }] } },
    });
    const failure = await api.saveMailbox({ host: "h", port: 70000, security: "tls", username: "u", after_fetch: "leave", fetch_interval_minutes: 30 }).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ApiError);
    expect((failure as ApiError).message).toBe("Port: Input should be less than or equal to 65535");
  });

  it("names each dashboard endpoint, encoding a sender's key as one segment", async () => {
    const { api } = fakeApi({});
    const urls: string[] = [];
    const fetcher = vi.fn(async (url: RequestInfo | URL) => {
      urls.push(String(url));
      return new Response(null, { status: 204 });
    });
    const real = new Api("/api", fetcher as unknown as typeof fetch);
    await real.overview(30);
    await real.domains();
    await real.domain("bücher.de", 7);
    await real.reports({ domain: "example.com", page: 2 });
    await real.report(7);
    await real.alerts();
    await real.alerts("resolved");
    await real.alertCounts();
    await real.acknowledge(3);
    await real.unacknowledge(3);
    await real.fetcherStatus();
    await real.requestWork("dns");
    await real.labelSender("net:192.0.2.0/24", { name: "Office", legitimate: true });
    await real.unlabelSender("net:192.0.2.0/24");
    expect(urls).toEqual([
      "/api/overview?days=30",
      "/api/domains",
      "/api/domains/b%C3%BCcher.de?days=7",
      "/api/reports?domain=example.com&page=2",
      "/api/reports/7",
      "/api/alerts?show=active",
      "/api/alerts?show=resolved",
      "/api/alerts/counts",
      "/api/alerts/3/acknowledge",
      "/api/alerts/3/unacknowledge",
      "/api/fetcher",
      "/api/fetcher/requests",
      "/api/senders?key=net%3A192.0.2.0%2F24",
      "/api/senders?key=net%3A192.0.2.0%2F24",
    ]);
    expect(real.reportFileUrl(7)).toBe("/api/reports/7/file");
    expect(api).toBeInstanceOf(Api);
  });

  it("reads a report's XML as text, and its refusals as errors", async () => {
    const answer = (response: unknown) =>
      new Api("/api", (async () => {
        if (response instanceof Response) return response;
        throw response;
      }) as unknown as typeof fetch);
    expect(await answer(new Response("<feedback/>", { status: 200 })).reportXml(7)).toBe("<feedback/>");
    const refused = await answer(new Response(JSON.stringify({ detail: "unreadable" }), { status: 422 })).reportXml(7).catch((error: unknown) => error);
    expect(refused).toMatchObject({ status: 422, message: "unreadable" });
    const proxy = await answer(new Response("<html>", { status: 502, statusText: "Bad Gateway" })).reportXml(7).catch((error: unknown) => error);
    expect(proxy).toMatchObject({ status: 502, message: "Bad Gateway" });
    const bare = await answer(new Response(JSON.stringify({}), { status: 500 })).reportXml(7).catch((error: unknown) => error);
    expect(bare).toMatchObject({ status: 500, message: "HTTP 500" });
    const offline = await answer(new TypeError("Failed to fetch")).reportXml(7).catch((error: unknown) => error);
    expect(offline).toMatchObject({ status: 0, message: "Failed to fetch" });
    const odd = await answer("odd").reportXml(7).catch((error: unknown) => error);
    expect(odd).toMatchObject({ status: 0, message: "odd" });
  });

  it("tells whoever listens when a request finds the session gone, and only then", async () => {
    const answers: Response[] = [];
    const api = new Api("/api", (async () => answers.shift()!) as unknown as typeof fetch);
    const ended = vi.fn();
    api.onSessionEnded = ended;
    const refusal = (status: number, detail: string) => new Response(JSON.stringify({ detail }), { status });

    answers.push(refusal(401, "invalid_login"), refusal(403, "not_authenticated"), refusal(500, "boom"));
    for (let i = 0; i < 3; i++) await api.overview(30).catch(() => undefined);
    expect(ended).not.toHaveBeenCalled();

    answers.push(refusal(401, "not_authenticated"));
    expect(await api.overview(30).catch((error: unknown) => error)).toMatchObject({ status: 401, message: "not_authenticated" });
    expect(ended).toHaveBeenCalledTimes(1);

    answers.push(refusal(401, "not_authenticated"));
    await api.reportXml(7).catch(() => undefined);
    expect(ended).toHaveBeenCalledTimes(2);

    api.onSessionEnded = undefined;
    answers.push(refusal(401, "not_authenticated"), refusal(401, "not_authenticated"));
    await api.overview(30).catch(() => undefined);
    await api.reportXml(7).catch(() => undefined);
    expect(ended).toHaveBeenCalledTimes(2);
  });
});
