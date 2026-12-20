import { describe, it, expect } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import { DecoderView } from "../DecoderView";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";

const OPS = [
  { id: "base64", name: "Base64", group: "encoding", directions: "both", args: [] },
  { id: "url", name: "URL", group: "encoding", directions: "both", args: [] },
];

function bytes(s: string): number[] {
  return Array.from(new TextEncoder().encode(s));
}

describe("DecoderView", () => {
  it("renders the empty pipeline state", async () => {
    setInvoke("decoder_list_ops", () => OPS);
    renderWithNav(<DecoderView />);
    expect(screen.getByText("Decoder")).toBeInTheDocument();
    expect(await screen.findByText(/No steps yet/)).toBeInTheDocument();
  });

  it("adds a step, picks an op, and shows decoded output from the pipeline", async () => {
    setInvoke("decoder_list_ops", () => OPS);
    // The backend decodes the input through the pipeline; return a fixed
    // decoded value so the output pane is deterministic.
    setInvoke("decoder_run", () => ({
      steps: [{ op_id: "base64", direction: "decode", bytes: bytes("hello"), printable_ratio: 1, error: null }],
      final_bytes: bytes("hello"),
    }));
    const user = makeUser();
    renderWithNav(<DecoderView />);

    await user.type(screen.getByPlaceholderText(/Paste input here/), "aGVsbG8=");
    await user.click(screen.getByRole("button", { name: /Add step/ }));

    // The step's op selector offers the backend-provided ops.
    expect(await screen.findByRole("option", { name: "Base64" })).toBeInTheDocument();
    // Decoded output surfaces.
    expect(await screen.findAllByText("hello")).not.toHaveLength(0);
    expect(wasCalled("decoder_run")).toBe(true);
  });

  it("shows no final output when a step fails", async () => {
    setInvoke("decoder_list_ops", () => OPS);
    setInvoke("decoder_run", () => ({
      steps: [{ op_id: "base64", direction: "decode", bytes: [], printable_ratio: 0, error: "bad input" }],
      final_bytes: bytes("%%"),
    }));
    const user = makeUser();
    renderWithNav(<DecoderView />);
    await user.type(screen.getByPlaceholderText(/Paste input here/), "%%");
    await user.click(screen.getByRole("button", { name: /Add step/ }));
    expect(await screen.findByText("bad input")).toBeInTheDocument();
    expect(screen.queryByText("Final output")).not.toBeInTheDocument();
  });

  it("runs smart decode against the backend", async () => {
    setInvoke("decoder_list_ops", () => OPS);
    setInvoke("decoder_smart", () => ({
      steps: [{ op_id: "base64", direction: "decode", bytes: bytes("hi"), printable_ratio: 1, error: null }],
      final_bytes: bytes("hi"),
      recognised: ["base64"],
    }));
    const user = makeUser();
    renderWithNav(<DecoderView />);

    await user.type(screen.getByPlaceholderText(/Paste input here/), "aGk=");
    await user.click(screen.getByRole("button", { name: /Smart decode/ }));

    await waitFor(() => expect(wasCalled("decoder_smart")).toBe(true));
    expect(lastCall("decoder_smart")?.args).toMatchObject({ input: "aGk=" });
    expect(await screen.findByText(/smart detected/)).toBeInTheDocument();
  });

  it("drops the smart-decode label once the input changes", async () => {
    setInvoke("decoder_smart", () => ({ steps: [], final_bytes: [], recognised: ["jwt"] }));
    const user = makeUser();
    renderWithNav(<DecoderView />);
    const input = screen.getByPlaceholderText(/Paste input here/);
    await user.type(input, "eyJ");
    await user.click(screen.getByRole("button", { name: /Smart decode/ }));
    expect(await screen.findByText(/smart detected/)).toBeInTheDocument();
    await user.type(input, "x");
    expect(screen.queryByText(/smart detected/)).not.toBeInTheDocument();
  });

  it("uses a direction the operation supports", async () => {
    const op = (id: string, directions: string) => ({ id, name: id, group: "g", directions, args: [] });
    setInvoke("decoder_list_ops", () => [op("md5", "encode_only"), op("jwt", "decode_only")]);
    const user = makeUser();
    renderWithNav(<DecoderView />);
    const directions = () => {
      const args = lastCall("decoder_run")?.args as {
        args: { pipeline: { steps: { direction: string }[] } };
      };
      return args.args.pipeline.steps.map((s) => s.direction);
    };
    await waitFor(() => expect(wasCalled("decoder_run")).toBe(true));
    await user.click(screen.getByRole("button", { name: "Add step" }));
    await waitFor(() => expect(directions()).toEqual(["encode"]));
    const operation = screen.getByRole("combobox", { name: "Step 1 operation" });
    await user.selectOptions(operation, "jwt");
    await waitFor(() => expect(directions()).toEqual(["decode"]));
    await user.selectOptions(operation, "md5");
    await waitFor(() => expect(directions()).toEqual(["encode"]));
  });
});
