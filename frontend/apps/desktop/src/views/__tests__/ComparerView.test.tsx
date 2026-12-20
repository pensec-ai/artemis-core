import { describe, it, expect } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { ComparerView } from "../ComparerView";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall } from "../../test/mocks/tauri-core";

describe("ComparerView", () => {
  it("renders both panes and the diff placeholder", () => {
    renderWithNav(<ComparerView />);
    expect(screen.getByText("Comparer")).toBeInTheDocument();
    expect(screen.getByText("Item 1")).toBeInTheDocument();
    expect(screen.getByText("Item 2")).toBeInTheDocument();
    expect(screen.getAllByText(/diff appears here/).length).toBeGreaterThan(0);
  });

  it("diffs two inputs and surfaces the stats", async () => {
    setInvoke("comparer_diff", () => ({
      granularity: "word",
      spans: [
        { tag: "equal", left: { start: 0, end: 5 }, right: { start: 0, end: 5 }, region_tag: null },
        { tag: "replace", left: { start: 5, end: 8 }, right: { start: 5, end: 9 }, region_tag: null },
      ],
      stats: { added: 1, removed: 1, similarity: 0.5, equal_runs: 1 },
    }));
    const user = makeUser();
    renderWithNav(<ComparerView />);

    const areas = screen.getAllByPlaceholderText(/paste here/);
    await user.type(areas[0], "hello foo");
    await user.type(areas[1], "hello barx");

    await waitFor(() => expect(screen.getByText(/sim 50\.0%/)).toBeInTheDocument());
    // `comparer_diff` is a struct-wrapped command: invoke(cmd, { args: {...} }).
    expect(lastCall("comparer_diff")?.args).toMatchObject({ args: { granularity: "word" } });
  });

  it("switches granularity", async () => {
    const user = makeUser();
    renderWithNav(<ComparerView />);
    await user.click(screen.getByRole("button", { name: "Byte" }));
    // Typing after the switch should diff at the chosen granularity.
    const areas = screen.getAllByPlaceholderText(/paste here/);
    await user.type(areas[0], "a");
    await waitFor(() => expect(lastCall("comparer_diff")?.args).toMatchObject({ args: { granularity: "byte" } }));
  });

  it("keeps line breaks when header spans arrive out of document order", async () => {
    const text = "GET /\nHost: é\nAccept: b";
    const range = (start: number, end: number) => ({
      tag: "equal",
      left: { start, end },
      right: { start, end },
      region_tag: null,
    });
    setInvoke("comparer_diff", () => ({
      granularity: "http_token",
      // Byte offsets, headers sorted by name: Accept before Host.
      spans: [range(0, 5), range(15, 24), range(6, 14)],
      stats: { added: 0, removed: 0, similarity: 1, equal_runs: 3 },
    }));
    const { container } = renderWithNav(<ComparerView />);
    fireEvent.change(screen.getAllByPlaceholderText(/paste here/)[0], { target: { value: text } });
    await waitFor(() => expect(container.querySelector("pre")?.textContent).toBe(text));
  });
});
