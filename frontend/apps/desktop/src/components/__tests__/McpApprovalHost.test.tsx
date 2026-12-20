import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { McpApprovalHost } from "../McpApprovalHost";
import { ANSWER_DELAY_MS } from "../ApprovalModal";
import { callsFor, setInvoke } from "../../test/mocks/tauri-core";
import { emit } from "../../test/mocks/tauri-event";

const pending = (id: string, tool: string) => ({
  id,
  tool,
  tier: "high",
  source: "mcp",
  client: "cursor/0.42",
  args_preview: "{}",
});

const answers = () => callsFor("mcp_resolve_approval").map((c) => c.args);
const allow = () => screen.getByRole("button", { name: "Allow once" });
const advance = (ms: number) =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });

async function setup() {
  setInvoke("mcp_list_pending", () => []);
  render(<McpApprovalHost />);
  await advance(0);
}

describe("McpApprovalHost", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("shows the request that would be sent", async () => {
    await setup();
    act(() => {
      emit("mcp-approval-pending", {
        ...pending("1", "repeater.send"),
        args_preview: JSON.stringify({ raw_b64: btoa("DELETE /users HTTP/1.1\r\n\r\n") }),
      });
    });
    expect(screen.getByLabelText("raw (decoded)")).toHaveTextContent("DELETE /users HTTP/1.1");
  });

  it("names the schedule that started a run", async () => {
    await setup();
    act(() => {
      emit("mcp-approval-pending", {
        ...pending("1", "scanner.active_scan"),
        source: "scheduler",
        client: "nightly",
      });
    });
    expect(screen.getByText("Schedule “nightly”")).toBeInTheDocument();
  });

  it("does not let a double-click answer the next request", async () => {
    await setup();
    act(() => {
      emit("mcp-approval-pending", pending("1", "repeater.send"));
      emit("mcp-approval-pending", pending("2", "intruder.launch"));
    });
    expect(screen.getByText("1 more waiting")).toBeInTheDocument();
    expect(allow()).toBeDisabled();
    await advance(ANSWER_DELAY_MS);

    fireEvent.click(allow());
    await advance(0);
    expect(screen.getByRole("dialog", { name: /intruder\.launch/ })).toBeInTheDocument();
    expect(allow()).toBeDisabled();
    fireEvent.click(allow());
    fireEvent.click(screen.getByRole("button", { name: "Deny" }));
    fireEvent.keyDown(document, { key: "Escape" });
    expect(answers()).toEqual([{ id: "1", allow: true }]);

    await advance(ANSWER_DELAY_MS);
    fireEvent.keyDown(document, { key: "Escape" });
    await advance(0);
    expect(answers()).toEqual([
      { id: "1", allow: true },
      { id: "2", allow: false },
    ]);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("closes an expired request and says so", async () => {
    await setup();
    act(() => emit("mcp-approval-pending", pending("1", "repeater.send")));
    act(() => emit("mcp-approval-resolved", { id: "1", outcome: "expired" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(
      "The request for repeater.send expired. It was not run.",
    );
  });

  it("says when Allow came too late", async () => {
    await setup();
    setInvoke("mcp_resolve_approval", () => {
      throw new Error("no pending approval with that id");
    });
    act(() => emit("mcp-approval-pending", pending("1", "repeater.send")));
    await advance(ANSWER_DELAY_MS);
    fireEvent.click(allow());
    await advance(0);
    expect(screen.getByRole("status")).toHaveTextContent("It was not allowed.");
  });
});
