import { describe, it, expect } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import { SequencerView } from "../SequencerView";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";

const SESSION = {
  n_tokens: 3,
  total_bits: 96,
  bit_entropy: 0.98,
  char_entropy: 3.9,
  per_position_entropy: [0.9, 0.8],
  fips_tests: [{ name: "Monobit", p_value: 0.4, statistic: 1.2, passed: true, note: null }],
  overall: "pass" as const,
};

describe("SequencerView", () => {
  it("renders the empty analysis prompt", () => {
    renderWithNav(<SequencerView />);
    expect(screen.getByText("Sequencer")).toBeInTheDocument();
    expect(screen.getByText(/Paste tokens and click Analyze/)).toBeInTheDocument();
  });

  it("analyzes pasted tokens and renders the FIPS verdict", async () => {
    setInvoke("sequencer_analyze", () => SESSION);
    const user = makeUser();
    renderWithNav(<SequencerView />);

    await user.type(screen.getByPlaceholderText(/paste tokens/), "deadbeef\ncafebabe\nfeedface");
    await user.click(screen.getByRole("button", { name: "Analyze" }));

    await waitFor(() => expect(wasCalled("sequencer_analyze")).toBe(true));
    // Even-length hex tokens auto-select the hex encoding.
    expect(lastCall("sequencer_analyze")?.args).toMatchObject({
      args: { encoding: "hex", tokens: ["deadbeef", "cafebabe", "feedface"] },
    });
    expect(await screen.findByText("Monobit")).toBeInTheDocument();
    expect(screen.getByText("FIPS battery")).toBeInTheDocument();
  });

  it("clears the token box", async () => {
    const user = makeUser();
    renderWithNav(<SequencerView />);
    const box = screen.getByPlaceholderText(/paste tokens/) as HTMLTextAreaElement;
    await user.type(box, "abcd");
    await user.click(screen.getByRole("button", { name: "Clear" }));
    expect(box.value).toBe("");
  });
});
