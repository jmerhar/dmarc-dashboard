/** Mail providers whose IMAP server the mailbox form can fill in. */

import type { MailboxIn } from "./api";

export interface Preset {
  id: string;
  label: string;
  host: string;
  port: number;
  security: MailboxIn["security"];
  /** What to know about logging in to it, shown under the form's password. */
  hint: string;
}

export const PRESETS: Preset[] = [
  {
    id: "gmail",
    label: "Gmail",
    host: "imap.gmail.com",
    port: 993,
    security: "tls",
    hint: "Use an app password; it needs 2-Step Verification. A Gmail label is a folder with the same name, e.g. DMARC.",
  },
  {
    id: "outlook",
    label: "Outlook.com",
    host: "outlook.office365.com",
    port: 993,
    security: "tls",
    hint: "",
  },
  {
    id: "fastmail",
    label: "Fastmail",
    host: "imap.fastmail.com",
    port: 993,
    security: "tls",
    hint: "Use an app password, made in Fastmail's settings under Privacy & Security.",
  },
  {
    id: "icloud",
    label: "iCloud",
    host: "imap.mail.me.com",
    port: 993,
    security: "tls",
    hint: "Use an app-specific password, made in your Apple Account's sign-in settings.",
  },
];

/** The id of the "Other" choice: a server typed in by hand. */
export const OTHER = "other";

/** The preset whose server is `host`, or {@link OTHER}. */
export function presetFor(host: string | null | undefined): string {
  const wanted = (host ?? "").trim().toLowerCase();
  return PRESETS.find((preset) => preset.host === wanted)?.id ?? OTHER;
}
