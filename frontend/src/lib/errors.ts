/** What to tell a person when a request fails. */

import { ApiError } from "./api";

/** The message for each of the API's refusal codes. */
const BY_CODE: Record<string, string> = {
  invalid_login: "That username and password do not match.",
  too_many_attempts: "Too many attempts; wait a minute and try again.",
  already_set_up: "The app is already set up; log in instead.",
  password_too_short: "The password needs at least 10 characters.",
  password_required: "Enter the mailbox's password.",
  wrong_password: "The current password is not right.",
  notifications_off: "No notification URL is set; enter one first.",
  notification_failed: "The notification could not be sent; check the URL.",
  passkey_rejected: "The passkey's answer could not be verified.",
  passkey_unknown: "That passkey is not on any account here.",
  passkey_expired: "That took too long; try again.",
  passkey_exists: "This device already has a passkey here.",
  not_found: "That is no longer here.",
  file_missing: "The report's file is no longer in the archive.",
  unreadable: "The report's file could not be read.",
  resolved: "That alert has already resolved.",
  invalid: "Some of that is not valid.",
};

/**
 * A failure as a sentence: the API's code explained, an unreachable server, the server's own
 * sentence for a rejected form (422), or the raw reason.
 */
export function errorMessage(failure: unknown): string {
  if (failure instanceof ApiError) {
    if (failure.status === 0) return "The app cannot be reached; check the connection.";
    const known = BY_CODE[failure.message];
    if (known) return known;
    if (failure.status === 422) return `Not accepted: ${failure.message.replace(/\.$/, "")}.`;
  }
  return `Something went wrong (${failure instanceof Error ? failure.message : String(failure)}).`;
}
