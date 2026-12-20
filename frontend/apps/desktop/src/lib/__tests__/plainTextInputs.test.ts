import { describe, it, expect, vi } from "vitest";
import { installPlainTextInputs } from "../plainTextInputs";

describe("installPlainTextInputs", () => {
  it("covers existing fields and fields added later", async () => {
    const root = document.createElement("div");
    root.innerHTML = "<input>";
    const stop = installPlainTextInputs(root);
    const added = document.createElement("div");
    added.innerHTML = "<textarea></textarea>";
    root.append(added);

    await vi.waitFor(() =>
      expect(root.querySelector("textarea")).toHaveAttribute("autocorrect", "off"),
    );
    for (const field of root.querySelectorAll("input, textarea")) {
      expect(field).toHaveAttribute("spellcheck", "false");
      expect(field).toHaveAttribute("autocapitalize", "off");
    }
    stop();
  });
});
