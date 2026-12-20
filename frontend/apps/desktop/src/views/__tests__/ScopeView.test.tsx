import { afterEach, describe, it, expect, vi } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import { ScopeView } from "../ScopeView";
import type { ScopeRule } from "../../ipc";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, callsFor, wasCalled } from "../../test/mocks/tauri-core";

const rule = (host: string | null, extra: Partial<ScopeRule> = {}): ScopeRule => ({
  include: true,
  host_suffix: host,
  host_regex: null,
  path_prefix: null,
  https_only: false,
  ...extra,
});

/** A backend that keeps the rule list, as the real one does. */
function scopeBackend(initial: ScopeRule[] = []) {
  const state = { rules: initial };
  setInvoke("scope_get", () => state.rules);
  setInvoke("scope_add", (a) => (state.rules = [...state.rules, a?.rule as ScopeRule]));
  setInvoke("scope_remove", (a) => {
    const gone = JSON.stringify(a?.rule);
    return (state.rules = state.rules.filter((r) => JSON.stringify(r) !== gone));
  });
  return state;
}

const addButton = () => screen.getByRole("button", { name: "Add rule" });
const hostField = () => screen.getByRole("textbox", { name: "Host suffix" });
const pathField = () => screen.getByRole("textbox", { name: "Path prefix" });

describe("ScopeView", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("explains that nothing is in scope by default", async () => {
    renderWithNav(<ScopeView />);
    expect(screen.getByText(/Nothing is in scope until you/)).toBeInTheDocument();
    // Let the mount-time scope_get settle inside act().
    await waitFor(() => expect(wasCalled("scope_get")).toBe(true));
  });

  it("loads existing rules from the backend", async () => {
    scopeBackend([rule("example.com", { path_prefix: "/api", https_only: true })]);
    renderWithNav(<ScopeView />);
    expect(await screen.findByText("INCLUDE")).toBeInTheDocument();
    expect(screen.getByText("example.com")).toBeInTheDocument();
    expect(screen.getByText("/api")).toBeInTheDocument();
  });

  it("adds an include rule and clears the form", async () => {
    scopeBackend();
    const user = makeUser();
    renderWithNav(<ScopeView />);

    await user.type(hostField(), "target.test");
    await user.click(addButton());

    expect(await screen.findByText("target.test")).toBeInTheDocument();
    expect(lastCall("scope_add")?.args).toEqual({ rule: rule("target.test") });
    expect(hostField()).toHaveValue("");
  });

  it("does not add a blank rule by button or Enter", async () => {
    scopeBackend();
    const user = makeUser();
    renderWithNav(<ScopeView />);
    await waitFor(() => expect(wasCalled("scope_get")).toBe(true));

    for (const blank of ["", " ", "."]) {
      await user.clear(hostField());
      await user.type(hostField(), `${blank}{Enter}`);
      expect(addButton()).toBeDisabled();
    }
    expect(wasCalled("scope_add")).toBe(false);

    await user.clear(hostField());
    await user.type(hostField(), "app.test{Enter}");
    expect(await screen.findByText("app.test")).toBeInTheDocument();
  });

  it("confirms an include rule that covers any host", async () => {
    scopeBackend();
    const user = makeUser();
    renderWithNav(<ScopeView />);
    await user.type(pathField(), "/api");
    await waitFor(() => expect(addButton()).toBeEnabled());

    await user.click(addButton());
    await user.click(await screen.findByRole("button", { name: "Cancel" }));
    expect(wasCalled("scope_add")).toBe(false);
    expect(pathField()).toHaveValue("/api");

    await user.click(addButton());
    await user.click(await screen.findByRole("button", { name: "Include any host" }));
    expect(await screen.findByText("any host")).toBeInTheDocument();
    expect(lastCall("scope_add")?.args).toEqual({ rule: rule(null, { path_prefix: "/api" }) });
  });

  it("keeps the draft and shows the error when a rule is refused", async () => {
    scopeBackend();
    setInvoke("scope_add", () => {
      throw "disk full";
    });
    const user = makeUser();
    renderWithNav(<ScopeView />);
    await user.type(hostField(), "target.test");
    await user.click(addButton());
    expect(await screen.findByText("disk full")).toBeInTheDocument();
    expect(hostField()).toHaveValue("target.test");
  });

  it("sends only the changed rule, so rules added elsewhere survive", async () => {
    const exclude = rule("admin.test", { include: false });
    const backend = scopeBackend([rule("old.test")]);
    const user = makeUser();
    renderWithNav(<ScopeView />);
    const remove = await screen.findByRole("button", { name: /Remove include rule for old\.test/ });

    backend.rules = [...backend.rules, exclude];
    await user.click(remove);
    expect(await screen.findByText("admin.test")).toBeInTheDocument();
    expect(screen.queryByText("old.test")).not.toBeInTheDocument();
    expect(backend.rules).toEqual([exclude]);
    expect(wasCalled("scope_set")).toBe(false);
  });

  it("blocks edits until the rules load", async () => {
    setInvoke("scope_get", () => {
      throw "database is locked";
    });
    const user = makeUser();
    renderWithNav(<ScopeView />);
    expect(await screen.findByText(/database is locked/)).toBeInTheDocument();
    await user.type(hostField(), "target.test{Enter}");
    expect(addButton()).toBeDisabled();
    expect(callsFor("scope_add")).toHaveLength(0);

    scopeBackend();
    await user.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(addButton()).toBeEnabled());
    expect(screen.queryByText(/database is locked/)).not.toBeInTheDocument();
  });

  it("picks up changes made elsewhere while the tab is open", async () => {
    vi.useFakeTimers();
    const backend = scopeBackend();
    renderWithNav(<ScopeView />, { seed: (nav) => nav.setTab("scope") });
    await act(() => vi.advanceTimersByTimeAsync(100));
    backend.rules = [rule("from-arti.test")];
    await act(() => vi.advanceTimersByTimeAsync(2_000));
    expect(screen.getByText("from-arti.test")).toBeInTheDocument();
  });
});
