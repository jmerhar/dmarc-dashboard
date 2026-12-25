/** FastAPI's validation errors, as one sentence a person can act on. */

/** What each field the forms send is called on screen. */
const FIELD_NAMES: Record<string, string> = {
  host: "Server",
  port: "Port",
  security: "Security",
  username: "Username",
  password: "Password",
  folders: "Folders",
  search: "Search criteria",
  after_fetch: "After fetching",
  after_fetch_folder: "Move to folder",
  fetch_interval_minutes: "Fetch interval",
  fetch_since: "Read reports since",
  notify_url: "Notification URL",
  thresholds: "Thresholds",
  name: "Name",
  login: "Username",
};

/**
 * Each error as "Field: message", joined with "; ", or "invalid" when none has a message. The
 * field is the last named part of its location; an error about the whole body (a rule across
 * fields) has none and is its message alone. Pydantic's "Value error, " prefix is left off.
 */
export function validationMessage(detail: unknown[]): string {
  const parts: string[] = [];
  for (const item of detail) {
    if (!item || typeof item !== "object") continue;
    const { msg, loc } = item as { msg?: unknown; loc?: unknown };
    if (typeof msg !== "string" || msg === "") continue;
    const text = msg.replace(/^Value error, /, "");
    const field = Array.isArray(loc) ? loc.filter((part): part is string => typeof part === "string" && part !== "body").at(-1) : undefined;
    parts.push(field ? `${FIELD_NAMES[field] ?? field}: ${text}` : text);
  }
  return parts.length > 0 ? parts.join("; ") : "invalid";
}
