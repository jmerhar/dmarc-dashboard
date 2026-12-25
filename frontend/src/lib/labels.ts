/**
 * The words for the API's codes: a policy's state, a domain's readiness, an alert's kind, a
 * finding's severity. Each comes with a tone (the status colour it is shown in, always beside its
 * label and icon) so that no state is told by colour alone.
 */

/** A status colour: good, a warning, or bad; neutral for what is neither. */
export type Tone = "good" | "warn" | "bad" | "neutral";

export interface Status {
  label: string;
  tone: Tone;
}

const POLICY: Record<string, Status> = {
  enforcing: { label: "Enforcing", tone: "good" },
  partial: { label: "Partly enforcing", tone: "warn" },
  not_enforcing: { label: "Not enforcing", tone: "bad" },
};

/**
 * A domain's policy state, from the latest policy reporters saw. An enforcing policy applied to
 * only part of the mail (`pct` under 100) says so, as a warning: the rest is let through.
 */
export function policyStatus(status: string | null | undefined, pct?: number | null): Status {
  const known = status ? POLICY[status] : undefined;
  if (!known) return { label: "No policy seen", tone: "neutral" };
  if (status !== "not_enforcing" && pct !== null && pct !== undefined && pct < 100) {
    return { label: `${known.label} pct=${pct}`, tone: "warn" };
  }
  return known;
}

const READINESS: Record<string, Status> = {
  ready: { label: "Ready to enforce", tone: "good" },
  almost: { label: "Almost ready", tone: "warn" },
  not_yet: { label: "Not ready yet", tone: "bad" },
  no_reports: { label: "No reports to judge", tone: "neutral" },
};

/** Whether a domain could move to a stricter policy without losing its own mail. */
export function readinessStatus(verdict: string | null | undefined): Status {
  return (verdict && READINESS[verdict]) || { label: "No readiness yet", tone: "neutral" };
}

const ALERT_KINDS: Record<string, Status> = {
  actionable: { label: "Actionable", tone: "bad" },
  suspicious: { label: "Suspicious", tone: "warn" },
  operational: { label: "Operational", tone: "neutral" },
};

/** An alert's kind: something to fix, something that looks like forgery, or the app itself. */
export function alertKind(kind: string): Status {
  return ALERT_KINDS[kind] ?? { label: kind, tone: "neutral" };
}

const ALERT_STATES: Record<string, Status> = {
  open: { label: "Open", tone: "bad" },
  acknowledged: { label: "Acknowledged", tone: "warn" },
  resolved: { label: "Resolved", tone: "good" },
};

/** Where an alert stands. */
export function alertState(status: string): Status {
  return ALERT_STATES[status] ?? { label: status, tone: "neutral" };
}

const SEVERITIES: Record<string, Status> = {
  problem: { label: "Problem", tone: "bad" },
  actionable: { label: "Actionable", tone: "bad" },
  warning: { label: "Warning", tone: "warn" },
  spoofing: { label: "Spoofing", tone: "warn" },
  info: { label: "Info", tone: "neutral" },
};

/** How serious a DNS finding or a report flag is. */
export function severity(code: string): Status {
  return SEVERITIES[code] ?? { label: code, tone: "neutral" };
}

/** The rank of a severity, worst first, for sorting findings. */
export function severityRank(code: string): number {
  const order = ["problem", "actionable", "warning", "spoofing", "info"];
  const at = order.indexOf(code);
  return at < 0 ? order.length : at;
}

const KINDS: Record<string, string> = {
  esp: "Email service",
  mailbox_provider: "Mailbox provider",
  forwarder: "Forwarder",
  unknown: "Unknown",
};

/** What sort of sender it is. */
export const senderKind = (kind: string): string => KINDS[kind] ?? kind;

const FORWARDING: Record<string, string> = {
  forwarded: "Forwarded (the receiver said so)",
  mailing_list: "Mailing list (the receiver said so)",
  trusted_forwarder: "Trusted forwarder (the receiver said so)",
  local_policy: "Receiver's local policy",
  known_forwarder: "A known forwarder",
  dkim_broken: "DKIM broken in transit",
  unaligned: "Authenticated, but not as the domain",
  spoofing: "Nothing authenticated",
};

/** A forwarding report's category of failing mail. */
export const forwardingCategory = (category: string): string => FORWARDING[category] ?? category.replaceAll("_", " ");

const RUN_STATES: Record<string, Status> = {
  ok: { label: "OK", tone: "good" },
  running: { label: "Running", tone: "neutral" },
  failed: { label: "Failed", tone: "bad" },
  not_configured: { label: "No mailbox", tone: "warn" },
  error: { label: "Could not read", tone: "bad" },
  auth_failed: { label: "Login refused", tone: "bad" },
  password_unreadable: { label: "Password unreadable", tone: "bad" },
};

/** How a fetcher run, or the mailbox, went. */
export function runState(status: string | null): Status {
  return (status && RUN_STATES[status]) || { label: status ?? "Not yet", tone: "neutral" };
}

const OUTCOMES: Record<string, Status> = {
  imported: { label: "Imported", tone: "good" },
  duplicate: { label: "Duplicate", tone: "neutral" },
  no_reports: { label: "No report", tone: "neutral" },
  failed: { label: "Failed", tone: "bad" },
};

/** What reading one message came to. */
export function messageOutcome(outcome: string): Status {
  return OUTCOMES[outcome] ?? { label: outcome, tone: "neutral" };
}

const DNS_LOOKUPS: Record<string, string> = {
  dmarc: "The DMARC lookup",
  spf: "The SPF lookup",
  dkim: "The DKIM lookups",
  mail: "The MX, MTA-STS and TLS-RPT lookups",
};

/** The lookups behind one part of a DNS check, as a sentence's subject: "The SPF lookup". */
export const dnsLookups = (part: string): string => DNS_LOOKUPS[part] ?? `The ${part} lookup`;
