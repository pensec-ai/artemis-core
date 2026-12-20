import { describe, it, expect } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import { CollaboratorView } from "../CollaboratorView";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";

describe("CollaboratorView", () => {
  it("renders the local-mode warning banner by default", async () => {
    renderWithNav(<CollaboratorView />);
    expect(await screen.findByText(/Running in local mode/)).toBeInTheDocument();
  });

  it("generates an OAST payload", async () => {
    setInvoke("collaborator_generate", () => ({
      cid: "c-abc",
      host: "abc.oast.test",
      httpUrl: "http://abc.oast.test/x",
      smtpAddr: "abc@oast.test",
    }));
    const user = makeUser();
    renderWithNav(<CollaboratorView />);

    await user.click(await screen.findByRole("button", { name: /Generate payload/ }));

    await waitFor(() => expect(wasCalled("collaborator_generate")).toBe(true));
    expect(await screen.findByDisplayValue("abc.oast.test")).toBeInTheDocument();
    expect(screen.getByText(/cid: c-abc/)).toBeInTheDocument();
  });

  it("applies a hosted-mode configuration", async () => {
    setInvoke("collaborator_configure", () => ({ mode: "hosted", health: "ok", healthReason: null }));
    const user = makeUser();
    renderWithNav(<CollaboratorView />);

    await user.click(await screen.findByRole("radio", { name: "hosted" }));
    await user.click(screen.getByRole("button", { name: "Apply" }));

    await waitFor(() => expect(wasCalled("collaborator_configure")).toBe(true));
    expect(lastCall("collaborator_configure")?.args).toMatchObject({ mode: "hosted" });
  });

  it("polls for interactions", async () => {
    setInvoke("collaborator_poll", () => [
      { id: "i1", cid: "c-abc", kind: "http", remoteAddr: "9.9.9.9", receivedAt: new Date().toISOString(), query: null },
    ]);
    const user = makeUser();
    renderWithNav(<CollaboratorView />);

    await user.click(screen.getByRole("button", { name: /Poll now/ }));
    await waitFor(() => expect(wasCalled("collaborator_poll")).toBe(true));
    expect(await screen.findByText("9.9.9.9")).toBeInTheDocument();
  });

  it("lists recorded interactions without repeating polled ones", async () => {
    const row = { id: "i1", cid: "c", kind: "http", remoteAddr: "9.9.9.9", receivedAt: new Date().toISOString(), query: null };
    setInvoke("collaborator_interactions", () => [row]);
    setInvoke("collaborator_poll", () => [row]);
    const user = makeUser();
    renderWithNav(<CollaboratorView />);
    expect(await screen.findByText("9.9.9.9")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Poll now/ }));
    await waitFor(() => expect(wasCalled("collaborator_poll")).toBe(true));
    expect(screen.getAllByText("9.9.9.9")).toHaveLength(1);
  });

  it("formats epoch interaction times", async () => {
    setInvoke("collaborator_poll", () => [
      { id: "i1", cid: "c", kind: "dns", remoteAddr: "9.9.9.9", receivedAt: String(Date.now() / 1000 - 180), query: null },
    ]);
    const user = makeUser();
    renderWithNav(<CollaboratorView />);
    await user.click(screen.getByRole("button", { name: /Poll now/ }));
    expect(await screen.findByText("3m ago")).toBeInTheDocument();
  });
});
