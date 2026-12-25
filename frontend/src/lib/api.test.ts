import { describe, expect, it } from "vitest";
import { fakeApi } from "../testing";
import { ApiError } from "./api";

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
});
