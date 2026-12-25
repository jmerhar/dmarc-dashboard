import { describe, expect, it } from "vitest";
import { ApiError } from "./api";
import { errorMessage } from "./errors";

describe("errorMessage", () => {
  it("explains the API's codes, and says when it cannot be reached", () => {
    expect(errorMessage(new ApiError(401, "invalid_login"))).toBe("That username and password do not match.");
    expect(errorMessage(new ApiError(422, "password_required"))).toBe("Enter the mailbox's password.");
    expect(errorMessage(new ApiError(0, "Failed to fetch"))).toBe("The app cannot be reached; check the connection.");
  });

  it("passes on the server's own sentence for a rejected form", () => {
    expect(errorMessage(new ApiError(422, "The IMAP host is empty."))).toBe("Not accepted: The IMAP host is empty.");
    expect(errorMessage(new ApiError(422, "warn_rate must be between 0 and 100"))).toBe(
      "Not accepted: warn_rate must be between 0 and 100.",
    );
  });

  it("passes on anything else", () => {
    expect(errorMessage(new ApiError(500, "boom"))).toBe("Something went wrong (boom).");
    expect(errorMessage("plain")).toBe("Something went wrong (plain).");
  });
});
