import { describe, expect, it } from "vitest";
import { OTHER, presetFor } from "./presets";

describe("presetFor", () => {
  it("finds the provider by its server, and calls anything else Other", () => {
    expect(presetFor("imap.gmail.com")).toBe("gmail");
    expect(presetFor(" IMAP.Mail.Me.com ")).toBe("icloud");
    expect(presetFor("imap.example.com")).toBe(OTHER);
    expect(presetFor(null)).toBe(OTHER);
  });
});
