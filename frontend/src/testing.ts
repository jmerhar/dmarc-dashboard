/** A fake API for the interface's tests: the real client, over a fetch that answers from a table. */

import type { Authenticator } from "@jmerhar/jigkit/passkeys";
import { vi } from "vitest";
import { Api, type Me, type Settings } from "./lib/api";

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

/** An Api whose requests are answered from `answers`, keyed "METHOD /path", and recorded. */
export function fakeApi(answers: Record<string, Answer>) {
  const calls: { method: string; path: string; body: unknown }[] = [];
  const fetcher = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const path = String(url).replace(/^\/api/, "").split("?")[0]!;
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    calls.push({ method, path, body });
    let answer = answers[`${method} ${path}`];
    if (typeof answer === "function") answer = (answer as (body: unknown) => unknown)(body);
    if (answer === undefined) return new Response(null, { status: 204 });
    const { status, body: payload } =
      answer && typeof answer === "object" && typeof (answer as { status?: unknown }).status === "number"
        ? (answer as { status: number; body?: unknown })
        : { status: 200, body: answer };
    return new Response(payload === undefined ? null : JSON.stringify(payload), { status });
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
