import { describe, it, expect } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import { SessionsView } from "../SessionsView";
import { useNav } from "../../context";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";

const RULE = {
  id: "sr1",
  name: "app login",
  enabled: true,
  hostSuffix: "app.test",
  pathPrefix: null,
  tools: ["scanner" as const],
  macroId: null,
};

describe("SessionsView", () => {
  it("renders the toolbar and rule form", async () => {
    renderWithNav(<SessionsView />);
    expect(screen.getByText("Sessions")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Save rule/ })).toBeInTheDocument();
    // Let the mount-time macros/rules fetch settle inside act().
    await waitFor(() => expect(wasCalled("session_rules_list")).toBe(true));
  });

  it("lists existing session rules", async () => {
    setInvoke("session_rules_list", () => [RULE]);
    renderWithNav(<SessionsView />);
    expect(await screen.findByText("app login")).toBeInTheDocument();
  });

  it("requires a name before saving", async () => {
    const user = makeUser();
    renderWithNav(<SessionsView />);
    await user.click(screen.getByRole("button", { name: /Save rule/ }));
    expect(await screen.findByText(/Enter a name/)).toBeInTheDocument();
  });

  it("saves a new rule via session_rules_set", async () => {
    setInvoke("session_rules_set", () => ({ id: "new" }));
    const user = makeUser();
    renderWithNav(<SessionsView />);

    await user.type(screen.getByPlaceholderText(/app\.example\.com login/), "my rule");
    await user.click(screen.getByRole("button", { name: /Save rule/ }));

    await waitFor(() => expect(wasCalled("session_rules_set")).toBe(true));
    expect(lastCall("session_rules_set")?.args).toMatchObject({ name: "my rule" });
  });

  it("deletes a rule and reports a macro that is still in use", async () => {
    setInvoke("session_rules_list", () => [RULE]);
    setInvoke("macros_list", () => [
      { id: "m1", name: "login", stepCount: 1, updatedAt: "2026-01-01T00:00:00Z" },
    ]);
    setInvoke("session_rules_delete", () => null);
    setInvoke("macros_delete", () => {
      throw 'session rule "app login" uses this macro';
    });
    const user = makeUser();
    renderWithNav(<SessionsView />);

    await user.click(await screen.findByRole("button", { name: "Delete macro login" }));
    expect(wasCalled("macros_delete")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Delete" }));
    expect(await screen.findByText(/uses this macro/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Delete rule app login" }));
    expect(wasCalled("session_rules_delete")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(lastCall("session_rules_delete")?.args).toEqual({ id: "sr1" }));
  });

  it("reloads macros when the tab is opened", async () => {
    let macros: object[] = [];
    setInvoke("macros_list", () => macros);
    const user = makeUser();
    function Open() {
      const { setTab } = useNav();
      return <button onClick={() => setTab("sessions")}>open tab</button>;
    }
    renderWithNav(<SessionsView />, { extra: <Open /> });
    expect(await screen.findByText("No macros recorded yet.")).toBeInTheDocument();

    macros = [{ id: "m1", name: "recorded login", stepCount: 2, updatedAt: "2026-01-01T00:00:00Z" }];
    await user.click(screen.getByRole("button", { name: "open tab" }));
    expect((await screen.findAllByText("recorded login")).length).toBeGreaterThan(0);
  });

  it("toggles a bound tool only from its own button", async () => {
    const user = makeUser();
    renderWithNav(<SessionsView />);
    const scanner = screen.getByRole("button", { name: "scanner" });
    await user.click(screen.getByText("Bound tools"));
    expect(scanner).toHaveAttribute("aria-pressed", "true");
    expect(scanner.closest("label")).toBeNull();
    await user.click(scanner);
    expect(scanner).toHaveAttribute("aria-pressed", "false");
  });

  it("selects a rule from the keyboard", async () => {
    setInvoke("session_rules_list", () => [RULE]);
    setInvoke("cookie_jar_get", () => []);
    const user = makeUser();
    renderWithNav(<SessionsView />);
    (await screen.findByRole("button", { name: "app login" })).focus();
    await user.keyboard("{Enter}");
    await waitFor(() => expect(lastCall("cookie_jar_get")?.args).toEqual({ ruleId: "sr1" }));
  });

  it("rejects invalid logout status codes", async () => {
    const user = makeUser();
    renderWithNav(<SessionsView />);
    await user.type(screen.getByPlaceholderText(/app\.example\.com login/), "r");
    await user.type(screen.getByPlaceholderText("401, 403"), "401, login");
    await user.click(screen.getByRole("button", { name: /Save rule/ }));
    expect(await screen.findByText(/Status codes must be numbers/)).toBeInTheDocument();
    expect(wasCalled("session_rules_set")).toBe(false);
  });
});
