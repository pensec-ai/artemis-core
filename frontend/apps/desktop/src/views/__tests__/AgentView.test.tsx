import { describe, it, expect, vi } from "vitest";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { AgentView } from "../AgentView";
import { makeUser, renderWithNav } from "../../test/render";
import { callsFor, Channel, lastCall, setInvoke, wasCalled } from "../../test/mocks/tauri-core";
import type { AgentEvent } from "../../ipc";

const PROVIDER = {
  id: "anthropic",
  kind: "anthropic" as const,
  name: "Anthropic",
  base_url: null,
  default_model: "claude-3",
  flags: { native_tool_use: true, streaming: true, prompt_caching: true },
  has_key: true,
};

describe("AgentView", () => {
  it("renders the Arti drawer with no chat selected", async () => {
    renderWithNav(<AgentView />);
    // Mount pulls providers / sessions / engagements.
    await waitFor(() => expect(wasCalled("provider_list")).toBe(true));
    expect(await screen.findByText(/No chat selected/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /New chat/ })).toBeInTheDocument();
  });

  it("loads configured providers and existing sessions without crashing", async () => {
    setInvoke("provider_list", () => [PROVIDER]);
    setInvoke("agent_list_sessions", () => [
      {
        id: "sess1",
        created_at: new Date().toISOString(),
        model: "claude-3",
        provider: "anthropic",
        title: "recon chat",
        tokens_in: 0,
        tokens_out: 0,
        cost_usd: 0,
        tip_hash: "h",
        provider_id: "anthropic",
        label: null,
        system_prompt_override: null,
        engagement_id: "ad-hoc",
        airgap: true,
        max_output: 1234,
        max_cost_usd: 5,
      },
    ]);
    renderWithNav(<AgentView />);
    await waitFor(() => expect(wasCalled("agent_list_sessions")).toBe(true));
    // The session picker appears and lists the loaded session (labelled by
    // its model, since this row has no explicit label).
    const picker = await screen.findByRole("combobox", { name: "Chat" });
    expect(picker).toBeInTheDocument();
    expect(await screen.findByRole("option", { name: /Chat 1 · claude-3/ })).toBeInTheDocument();

    // Settings show the limits stored on the selected chat.
    const user = makeUser();
    await user.selectOptions(picker, "sess1");
    await user.click(screen.getByRole("button", { name: "Arti settings" }));
    await waitFor(() =>
      expect(screen.getByRole("checkbox", { name: /Airgap: block/ })).toBeChecked(),
    );
    expect(screen.getByDisplayValue("1234")).toBeInTheDocument();
  });

  it("asks for a key only when the provider needs one", async () => {
    const compat = { ...PROVIDER, id: "c", kind: "openai_compat" as const, has_key: false };
    setInvoke("provider_list", () => [{ ...compat, base_url: "https://api.example.com/v1" }]);
    const remote = renderWithNav(<AgentView />);
    expect(await screen.findByText(/has no key/)).toBeInTheDocument();
    remote.unmount();

    setInvoke("provider_list", () => [{ ...compat, base_url: "http://127.0.0.1:11434/v1" }]);
    renderWithNav(<AgentView />);
    await waitFor(() => expect(screen.getByRole("button", { name: /New chat/ })).toBeEnabled());
    expect(screen.queryByText(/has no key/)).not.toBeInTheDocument();
  });

  function chatRow(id: string, label: string, created_at: string) {
    return {
      id,
      created_at,
      model: "claude-3",
      provider: "anthropic",
      title: label,
      tokens_in: 0,
      tokens_out: 0,
      cost_usd: 0,
      tip_hash: "h",
      provider_id: "anthropic",
      label,
      system_prompt_override: null,
      engagement_id: "ad-hoc",
      airgap: false,
      max_output: null,
      max_cost_usd: null,
    };
  }

  const stored = (id: unknown) => [
    { id: "1", seq: 1, role: "user", content: `"stored in ${id}"`, created_at: "" },
  ];

  function twoChats() {
    setInvoke("provider_list", () => [PROVIDER]);
    setInvoke("agent_list_sessions", () => [
      chatRow("a", "Alpha", "2026-01-02T00:00:00Z"),
      chatRow("b", "Beta", "2026-01-01T00:00:00Z"),
    ]);
    setInvoke("agent_load_messages", (args) => stored(args?.sessionId));
  }

  it("keeps a running reply in its own chat and stops the chat on screen", async () => {
    twoChats();
    let finish = () => {};
    setInvoke("agent_send_turn", () => new Promise<void>((r) => (finish = r)));
    const user = makeUser();
    renderWithNav(<AgentView />);
    expect(await screen.findByText("stored in a")).toBeInTheDocument();

    await user.type(screen.getByRole("textbox", { name: "Message" }), "hello{Enter}");
    const channel = lastCall("agent_send_turn")!.args!.onEvent as Channel<AgentEvent>;
    act(() => channel.__emit({ kind: "text", text: "first " }));
    expect(screen.getByText("first")).toBeInTheDocument();

    const picker = screen.getByRole("combobox", { name: "Chat" });
    await user.selectOptions(picker, "b");
    expect(await screen.findByText("stored in b")).toBeInTheDocument();
    act(() => channel.__emit({ kind: "text", text: "second" }));
    expect(screen.queryByText(/second/)).not.toBeInTheDocument();
    // Beta is idle, so there is nothing to stop in it.
    expect(screen.queryByRole("button", { name: "Stop" })).not.toBeInTheDocument();

    await user.selectOptions(picker, "a");
    expect(screen.getByText("first second")).toBeInTheDocument();
    expect(screen.getByText("stored in a")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Stop" }));
    expect(callsFor("agent_cancel").map((c) => c.args)).toEqual([{ sessionId: "a" }]);

    await act(async () => {
      channel.__emit({ kind: "turn_end", reason: "tool_call_cap_hit" });
      finish();
    });
    expect(screen.getByText(/reached the tool call limit/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Send" })).toBeInTheDocument();
  });

  it("shows the real tier of stored tool calls, or none for a removed tool", async () => {
    twoChats();
    setInvoke("agent_tools_list", () => [
      { name: "repeater.send", description: "", tier: "high" },
    ]);
    const calls = ["repeater.send", "gone.tool"].map((name) => ({
      kind: "tool_use",
      id: name,
      name,
      input: {},
    }));
    setInvoke("agent_load_messages", () => [
      { id: "1", seq: 1, role: "assistant", content: JSON.stringify(calls), created_at: "" },
    ]);
    renderWithNav(<AgentView />);
    const card = (name: string) => screen.getByRole("button", { name: new RegExp(name) });
    await screen.findByText("repeater.send");
    expect(within(card("repeater.send")).getByText("high")).toBeInTheDocument();
    expect(within(card("gone.tool")).queryByText(/low|medium|high/)).not.toBeInTheDocument();
  });

  it("shows the built-in prompt for a chat without its own", async () => {
    twoChats();
    setInvoke("agent_default_system_prompt", () => "built-in text");
    setInvoke("agent_session_get_system_prompt", () => null);
    const user = makeUser();
    renderWithNav(<AgentView />);
    await screen.findByText("stored in a");
    await user.click(screen.getByRole("button", { name: "Arti settings" }));
    expect(await screen.findByDisplayValue("built-in text")).toBeInTheDocument();
    expect(screen.queryByText(/custom prompt in this chat/)).not.toBeInTheDocument();
  });

  it("does not call actions it cannot verify altered", async () => {
    twoChats();
    setInvoke("agent_audit_verify", () => ({ ok: false, broken_seq: null, unverifiable: true }));
    const user = makeUser();
    renderWithNav(<AgentView />);
    await screen.findByText("stored in a");
    await user.click(screen.getByRole("button", { name: "Arti settings" }));
    await user.click(await screen.findByRole("button", { name: "Verify integrity" }));
    expect(await screen.findByText("Cannot verify")).toBeInTheDocument();
    expect(screen.queryByText(/^Altered/)).not.toBeInTheDocument();
  });

  it("follows a reply unless the user scrolled up", async () => {
    twoChats();
    setInvoke("agent_send_turn", () => new Promise<void>(() => {}));
    const user = makeUser();
    renderWithNav(<AgentView />);
    const list = (await screen.findByText("stored in a")).closest<HTMLElement>(".overflow-auto")!;
    const scrollTo = vi.fn();
    Object.assign(list, { scrollTo });
    Object.defineProperty(list, "scrollHeight", { value: 1000 });
    Object.defineProperty(list, "clientHeight", { value: 100 });

    await user.type(screen.getByRole("textbox", { name: "Message" }), "hello{Enter}");
    const channel = lastCall("agent_send_turn")!.args!.onEvent as Channel<AgentEvent>;
    expect(scrollTo).toHaveBeenLastCalledWith({ top: 1000 });

    list.scrollTop = 200;
    fireEvent.scroll(list);
    act(() => channel.__emit({ kind: "text", text: "one" }));
    const before = scrollTo.mock.calls.length;
    act(() => channel.__emit({ kind: "text", text: " two" }));
    expect(scrollTo).toHaveBeenCalledTimes(before);

    list.scrollTop = 900;
    fireEvent.scroll(list);
    act(() => channel.__emit({ kind: "error", message: "over budget" }));
    expect(scrollTo).toHaveBeenCalledTimes(before + 1);
  });

  it("ignores a slow load for a chat that is no longer shown", async () => {
    twoChats();
    let release = () => {};
    setInvoke("agent_load_messages", (args) =>
      args?.sessionId === "a"
        ? new Promise((r) => (release = () => r(stored("a"))))
        : stored(args?.sessionId),
    );
    const user = makeUser();
    renderWithNav(<AgentView />);
    await waitFor(() => expect(wasCalled("agent_load_messages")).toBe(true));
    await user.selectOptions(screen.getByRole("combobox", { name: "Chat" }), "b");
    expect(await screen.findByText("stored in b")).toBeInTheDocument();
    await act(async () => release());
    expect(screen.getByText("stored in b")).toBeInTheDocument();
    expect(screen.queryByText("stored in a")).not.toBeInTheDocument();
  });

  it("asks before deleting a chat, starting on Cancel", async () => {
    twoChats();
    const user = makeUser();
    renderWithNav(<AgentView />);
    await screen.findByText("stored in a");
    await user.click(screen.getByRole("button", { name: "Delete chat" }));
    const dialog = screen.getByRole("dialog", { name: "Delete chat" });
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(wasCalled("agent_session_delete")).toBe(false);
  });
});
