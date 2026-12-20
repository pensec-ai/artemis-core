import { describe, it, expect } from "vitest";
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { IntruderView } from "../IntruderView";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";
import { emit } from "../../test/mocks/tauri-event";

// A staged request with one §…§ payload position already marked.
const STAGED = {
  key: "k1",
  label: "GET /search",
  scheme: "https",
  host: "app.test",
  port: 443,
  raw: "GET /search?q=§FUZZ§ HTTP/1.1\r\nHost: app.test\r\n\r\n",
};

const status = (attack_id: string, state: string) => ({
  attack_id,
  state,
  sent: 2,
  total: 9,
  elapsed_ms: 1,
  error: null,
  attack_type: "sniper",
  extracted_columns: [],
});

describe("IntruderView", () => {
  it("shows the empty state with no staged requests", () => {
    renderWithNav(<IntruderView />);
    expect(screen.getByText(/No staged requests yet/)).toBeInTheDocument();
  });

  it("renders the attack panel for a staged request", async () => {
    renderWithNav(<IntruderView />, { seed: (nav) => nav.sendToIntruder(STAGED) });
    expect(await screen.findByText("GET /search")).toBeInTheDocument();
    // One §…§ pair => one position detected.
    expect(await screen.findByText("1")).toBeInTheDocument();
  });

  it("launches an attack via intruder_launch", async () => {
    setInvoke("intruder_launch", () => ({ attack_id: "att1", estimate: 1 }));
    // The results table (shown after launch) polls these.
    setInvoke("intruder_status", () => ({
      attack_id: "att1",
      state: "done",
      sent: 1,
      total: 1,
      elapsed_ms: 1,
      error: null,
      attack_type: "sniper",
      extracted_columns: [],
    }));
    setInvoke("intruder_results", () => ({ items: [], total: 0, done: true }));
    const user = makeUser();
    renderWithNav(<IntruderView />, { seed: (nav) => nav.sendToIntruder(STAGED) });

    // Provide a payload so the attack is non-empty.
    await user.type(await screen.findByPlaceholderText(/one payload per line/), "admin");
    await user.click(screen.getByRole("button", { name: /Start attack/ }));

    await waitFor(() => expect(wasCalled("intruder_launch")).toBe(true));
    // Struct-wrapped: invoke("intruder_launch", { args: {...} }).
    const args = lastCall("intruder_launch")?.args as { args?: { attack_type?: string } };
    expect(args.args?.attack_type).toBe("sniper");
  });

  it("keeps CRLFs in an edited multipart body", async () => {
    setInvoke("intruder_launch", () => ({ attack_id: "att1", estimate: 1 }));
    const raw =
      "POST /up HTTP/1.1\r\nHost: app.test\r\n\r\n--b\r\nX: 1\r\n\r\n§v§\r\n--b--\r\n";
    const user = makeUser();
    renderWithNav(<IntruderView />, { seed: (nav) => nav.sendToIntruder({ ...STAGED, raw }) });

    const editor = (await screen.findByDisplayValue(/POST \/up/)) as HTMLTextAreaElement;
    fireEvent.change(editor, { target: { value: editor.value.replace("X: 1", "X: 2") } });
    await user.type(screen.getByPlaceholderText(/one payload per line/), "admin");
    await user.click(screen.getByRole("button", { name: /Start attack/ }));

    await waitFor(() => expect(wasCalled("intruder_launch")).toBe(true));
    const args = lastCall("intruder_launch")?.args as { args?: { raw?: string } };
    expect(args.args?.raw).toBe(raw.replace("X: 1", "X: 2"));
  });

  const launched = () =>
    (lastCall("intruder_launch")?.args as { args: Record<string, unknown> }).args;

  it("keeps each request's attacks reachable while another is selected", async () => {
    let n = 0;
    setInvoke("intruder_launch", () => ({ attack_id: `att${++n}`, estimate: 9 }));
    setInvoke("intruder_status", (args) => status(String(args?.attackId), "running"));
    setInvoke("intruder_cancel", (args) => {
      setInvoke("intruder_status", () => status(String(args?.attackId), "cancelled"));
      return true;
    });
    const user = makeUser();
    renderWithNav(<IntruderView />, {
      seed: (nav) => {
        nav.sendToIntruder({ ...STAGED, key: "k2", label: "GET /other" });
        nav.sendToIntruder(STAGED);
      },
    });
    await user.type(await screen.findByPlaceholderText(/one payload per line/), "a");
    await user.click(screen.getByRole("button", { name: "Start attack" }));
    expect(await screen.findByRole("listbox", { name: "Attack results" })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^GET \/other/ }));
    expect(screen.getByRole("button", { name: "Start attack" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Cancel attack 1" }));
    const attack = await screen.findByRole("button", { name: /Attack 1 · Cancelled/ });
    expect(lastCall("intruder_cancel")?.args).toEqual({ attackId: "att1" });

    // A late update does not bring it back to life.
    act(() => emit("intruder-event", { type: "status", status: status("att1", "running") }));
    await user.click(attack);
    expect(screen.getByRole("listbox", { name: "Attack results" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Back" }));
    expect(screen.getByRole("button", { name: "Start attack" })).toBeInTheDocument();
  });

  it("lists attacks started by Arti or an MCP client", async () => {
    const fromTool = (state: string) => ({
      ...status("ext1", state),
      from_tool: true,
      target: "http://app.test:80",
    });
    setInvoke("intruder_status", () => fromTool("running"));
    setInvoke("intruder_results", () => ({ items: [], total: 0, done: false }));
    setInvoke("intruder_cancel", () => {
      setInvoke("intruder_status", () => fromTool("cancelled"));
      return true;
    });
    const user = makeUser();
    renderWithNav(<IntruderView />);
    await act(async () => emit("intruder-event", { type: "status", status: fromTool("running") }));
    expect(screen.getByText("http://app.test:80")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^Tool attack 1 · Running · 2\/9/ }));
    expect(screen.getByRole("listbox", { name: "Attack results" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Cancel tool attack 1" }));
    expect(await screen.findByRole("button", { name: /Tool attack 1 · Cancelled/ })).toBeVisible();
    expect(lastCall("intruder_cancel")?.args).toEqual({ attackId: "ext1" });
  });

  it("cancels a running attack before removing its request", async () => {
    setInvoke("intruder_launch", () => ({ attack_id: "att1", estimate: 9 }));
    setInvoke("intruder_status", () => status("att1", "running"));
    const user = makeUser();
    renderWithNav(<IntruderView />, { seed: (nav) => nav.sendToIntruder(STAGED) });
    await user.type(await screen.findByPlaceholderText(/one payload per line/), "a");
    await user.click(screen.getByRole("button", { name: "Start attack" }));
    await user.click(await screen.findByRole("button", { name: "Remove GET /search" }));
    expect(wasCalled("intruder_cancel")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Remove" }));
    expect(await screen.findByText(/No staged requests yet/)).toBeInTheDocument();
    expect(lastCall("intruder_cancel")?.args).toEqual({ attackId: "att1" });
  });

  it("blocks the launch on invalid numbers instead of changing them", async () => {
    setInvoke("intruder_launch", () => ({ attack_id: "att1", estimate: 1 }));
    const user = makeUser();
    renderWithNav(<IntruderView />, { seed: (nav) => nav.sendToIntruder(STAGED) });
    const start = await screen.findByRole("button", { name: "Start attack" });
    const set = (name: string, value: string) =>
      fireEvent.change(screen.getByRole("textbox", { name }), { target: { value } });

    await user.click(start);
    expect(screen.getByText("Set 1: add at least one payload.")).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Set 1 type" }), "numeric_range");
    for (const [field, bad, good, message] of [
      ["start", "abc", "1", /must be whole numbers/],
      ["step", "0", "2", /step cannot be 0/],
      ["end", "0", "5", /the range is empty/],
      ["format", "%s", "%03d", /format must be/],
      ["Concurrency", "0", "3", /from 1 to 256/],
      ["Timeout (ms)", "", "500", /1 ms or more/],
    ] as const) {
      set(field, bad);
      expect(screen.getAllByText(message).length).toBeGreaterThan(0);
      await user.click(start);
      expect(wasCalled("intruder_launch")).toBe(false);
      set(field, good);
    }
    await user.click(start);
    await waitFor(() => expect(wasCalled("intruder_launch")).toBe(true));
    expect(launched()).toMatchObject({
      concurrency: 3,
      timeout_ms: 500,
      payload_sets: [{ kind: "numeric_range", start: 1, end: 5, step: 2, format: "%03d" }],
    });
  });

  it("treats blank grep patterns as none and keeps non-ASCII HMAC keys", async () => {
    setInvoke("intruder_launch", () => ({ attack_id: "att1", estimate: 1 }));
    const user = makeUser();
    renderWithNav(<IntruderView />, { seed: (nav) => nav.sendToIntruder(STAGED) });
    await user.type(await screen.findByPlaceholderText(/one payload per line/), "a");
    await user.click(screen.getByRole("button", { name: /Grep/ }));
    const match = screen.getByRole("textbox", { name: "Match pattern" });
    await user.type(match, "x");
    await user.clear(match);
    await user.click(screen.getByRole("button", { name: "Add extract rule" }));
    await user.click(screen.getByRole("button", { name: "Add processor" }));
    await user.selectOptions(screen.getByRole("combobox", { name: "Processor 1 type" }), "HMAC");
    await user.type(screen.getByRole("textbox", { name: "HMAC key" }), "é€x");
    expect(screen.getByRole("textbox", { name: "HMAC key" })).toHaveValue("é€x");
    await user.click(screen.getByRole("button", { name: "Start attack" }));
    await waitFor(() => expect(wasCalled("intruder_launch")).toBe(true));
    expect(launched().grep_config).toBeNull();
    expect(launched().processor_configs).toEqual([
      { kind: "hmac", algo: "sha256", key: Array.from(new TextEncoder().encode("é€x")) },
    ]);
  });

  it("sends a binary body apart from the template", async () => {
    setInvoke("intruder_launch", () => ({ attack_id: "att1", estimate: 1 }));
    const rawB64 = btoa("POST /a HTTP/1.1\r\n\r\n\xff\xc2\xa7\x00");
    const user = makeUser();
    renderWithNav(<IntruderView />, {
      seed: (nav) => nav.sendToIntruder({ ...STAGED, raw: "", rawB64, truncated: true }),
    });
    const editor = await screen.findByRole("textbox", { name: "Request template" });
    expect(screen.getByText(/captured incomplete/)).toBeInTheDocument();
    fireEvent.change(editor, { target: { value: "POST /§a§ HTTP/1.1" } });
    await user.type(screen.getByPlaceholderText(/one payload per line/), "b");
    await user.click(screen.getByRole("button", { name: "Start attack" }));
    await waitFor(() => expect(wasCalled("intruder_launch")).toBe(true));
    expect(launched()).toMatchObject({
      raw: "POST /§a§ HTTP/1.1\r\n\r\n",
      body_b64: btoa("\xff\xc2\xa7\x00"),
    });
  });
});
