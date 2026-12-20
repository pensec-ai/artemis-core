import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import { screen } from "@testing-library/react";
import { IntruderResultsTable } from "../IntruderResultsTable";
import { renderWithNav, makeUser } from "../../test/render";
import { mockViewport } from "../../test/viewport";
import { setInvoke } from "../../test/mocks/tauri-core";

const row = (seq: number, payload: string, length: number, extracted: string | null) => ({
  seq,
  payload_preview: payload,
  status: 200,
  response_length: length,
  latency_ms: 1,
  error: null,
  grep_matched: false,
  extracted: [extracted],
});

const payloads = () => screen.getAllByText(/^p-/).map((e) => e.textContent);

describe("IntruderResultsTable", () => {
  beforeEach(() => {
    mockViewport();
    setInvoke("intruder_status", () => ({
      attack_id: "att1",
      state: "done",
      sent: 3,
      total: 3,
      elapsed_ms: 1,
      error: null,
      attack_type: "sniper",
      extracted_columns: ["balance"],
    }));
    setInvoke("intruder_results", () => ({
      items: [row(0, "p-a", 90, "10"), row(1, "p-b", 1000, null), row(2, "p-c", 200, "9")],
      total: 3,
      done: true,
    }));
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("cycles a column through ascending, descending and arrival order", async () => {
    const user = makeUser();
    renderWithNav(<IntruderResultsTable attackId="att1" onDone={() => {}} />);
    await screen.findByText("p-a");
    const length = screen.getByRole("button", { name: "Length" });
    await user.click(length);
    expect(payloads()).toEqual(["p-a", "p-c", "p-b"]);
    await user.click(length);
    expect(payloads()).toEqual(["p-b", "p-c", "p-a"]);
    await user.click(length);
    expect(payloads()).toEqual(["p-a", "p-b", "p-c"]);
  });

  it("sorts extract columns numerically with misses last", async () => {
    const user = makeUser();
    renderWithNav(<IntruderResultsTable attackId="att1" onDone={() => {}} />);
    await screen.findByText("p-a");
    await user.click(screen.getByRole("button", { name: "balance" }));
    expect(payloads()).toEqual(["p-c", "p-a", "p-b"]);
  });

  it("shows why the attack and single requests failed", async () => {
    setInvoke("intruder_status", () => ({
      attack_id: "att1",
      state: "failed",
      sent: 1,
      total: 3,
      elapsed_ms: 1,
      error: "invalid input for base64_decode",
      attack_type: "sniper",
      extracted_columns: [],
    }));
    setInvoke("intruder_results", () => ({
      items: [{ ...row(1, "p-a", 0, null), status: 0, error: "connection refused" }],
      total: 1,
      done: true,
    }));
    renderWithNav(<IntruderResultsTable attackId="att1" onDone={() => {}} />);
    expect(await screen.findByText("connection refused")).toBeInTheDocument();
    expect(screen.getByText("p-a")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("invalid input for base64_decode");
  });

  it("selects rows with the arrow keys", async () => {
    setInvoke("intruder_get", (args) => ({
      seq: 0,
      request: `request ${(args?.args as { seq: number }).seq}`,
      response: "",
      request_size: 0,
      response_size: 0,
    }));
    const user = makeUser();
    renderWithNav(<IntruderResultsTable attackId="att1" onDone={() => {}} />);
    await screen.findByText("p-a");
    screen.getByRole("listbox", { name: "Attack results" }).focus();
    await user.keyboard("{ArrowDown}{ArrowDown}");
    expect(screen.getByRole("option", { selected: true })).toHaveTextContent("p-b");
    expect(await screen.findByText("request 1")).toBeInTheDocument();
  });

  it("loads every page of a large attack", async () => {
    setInvoke("intruder_results", (args) => {
      const offset = (args?.args as { offset: number }).offset;
      const count = offset === 0 ? 5000 : 1;
      return {
        items: Array.from({ length: count }, (_, i) => row(offset + i, "p-x", 1, null)),
        total: 5001,
        done: true,
      };
    });
    const user = makeUser();
    renderWithNav(<IntruderResultsTable attackId="att1" onDone={() => {}} />);
    await user.click(screen.getByRole("button", { name: "#" }));
    await user.click(screen.getByRole("button", { name: /^#/ }));
    expect(await screen.findByText("5000")).toBeInTheDocument();
  });
});
