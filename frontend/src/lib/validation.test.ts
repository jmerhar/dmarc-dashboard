import { describe, expect, it } from "vitest";
import { validationMessage } from "./validation";

describe("validationMessage", () => {
  it("names each field as the form does, and leaves Pydantic's prefix off", () => {
    expect(
      validationMessage([
        { loc: ["body", "fetch_interval_minutes"], msg: "Input should be greater than or equal to 5" },
        { loc: ["body"], msg: "Value error, moving messages needs a folder to move them to" },
        { loc: ["body", "folders", 0], msg: "String should have at least 1 character" },
        { loc: ["body", "mystery"], msg: "Field required" },
      ]),
    ).toBe(
      "Fetch interval: Input should be greater than or equal to 5; moving messages needs a folder to move them to; " +
        "Folders: String should have at least 1 character; mystery: Field required",
    );
  });

  it("skips what it cannot read, and says invalid when nothing is left", () => {
    expect(validationMessage([null, "text", { msg: "" }, { loc: "body", msg: 3 }])).toBe("invalid");
    expect(validationMessage([{ msg: "Whole body wrong" }])).toBe("Whole body wrong");
  });
});
