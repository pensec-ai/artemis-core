import { describe, it, expect } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { InterceptView } from "../InterceptView";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";

const PENDING = {
  id: "x1",
  method: "POST",
  scheme: "https",
  host: "app.test",
  port: 443,
  path: "/login",
  tls: true,
  size: 120,
  direction: "request" as const,
};

describe("InterceptView", () => {
  it("renders the HTTP/WebSocket selector and off state", async () => {
    renderWithNav(<InterceptView />);
    expect(screen.getByRole("button", { name: "HTTP" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "WebSocket" })).toBeInTheDocument();
    expect(screen.getByText("Interception is off.")).toBeInTheDocument();
    // Let the mount-time interceptor_list settle inside act().
    await waitFor(() => expect(wasCalled("interceptor_list")).toBe(true));
  });

  it("toggles interception via interceptor_enable", async () => {
    setInvoke("interceptor_enable", () => ({ enabled: true, pending: 0 }));
    const user = makeUser();
    renderWithNav(<InterceptView />);
    await user.click(screen.getByRole("button", { name: /intercept is off/ }));
    await waitFor(() => expect(wasCalled("interceptor_enable")).toBe(true));
    expect(lastCall("interceptor_enable")?.args).toMatchObject({ on: true });
  });

  it("says when the rules pause nothing", async () => {
    setInvoke("interceptor_enable", () => ({ enabled: true, pending: 0 }));
    setInvoke("interceptor_rules_get", () => ({ default_action: "forward", rules: [] }));
    const user = makeUser();
    renderWithNav(<InterceptView />);
    await user.click(screen.getByRole("button", { name: /intercept is off/ }));
    expect(await screen.findByText(/Nothing will be paused/)).toBeInTheDocument();
  });

  it("selects a paused request and forwards it", async () => {
    setInvoke("interceptor_list", () => [PENDING]);
    setInvoke("interceptor_get", () => ({
      raw: "POST /login HTTP/1.1\r\nHost: app.test\r\n\r\nuser=a",
      size: 120,
      host: "app.test",
      port: 443,
      scheme: "https",
      direction: "request",
    }));
    const user = makeUser();
    renderWithNav(<InterceptView />);

    // The pending request row renders; its body loads into the editor.
    expect(await screen.findByText("/login")).toBeInTheDocument();
    await waitFor(() => expect(wasCalled("interceptor_get")).toBe(true));

    await user.click(screen.getByRole("button", { name: "Forward" }));
    await waitFor(() => expect(wasCalled("interceptor_forward")).toBe(true));
  });

  it("switches to the WebSocket panel", async () => {
    const user = makeUser();
    renderWithNav(<InterceptView />);
    await user.click(screen.getByRole("button", { name: "WebSocket" }));
    // The HTTP-only "intercept is off/on" toggle is gone once on the WS tab.
    expect(screen.queryByText("Interception is off.")).not.toBeInTheDocument();
  });

  it("forwards an edited request with CRLF, its LF body and a matching Content-Length", async () => {
    const raw = "POST /login HTTP/1.1\r\nHost: app.test\r\nContent-Length: 3\r\n\r\na\nb";
    setInvoke("interceptor_list", () => [PENDING]);
    setInvoke("interceptor_get", () => ({ ...PENDING, raw }));
    const user = makeUser();
    const { container } = renderWithNav(<InterceptView />);
    await screen.findByText("/login");
    const ta = container.querySelector("textarea") as HTMLTextAreaElement;
    await waitFor(() => expect(ta.value).toContain("a\nb"));

    fireEvent.change(ta, { target: { value: `${ta.value}cd` } });
    await user.click(screen.getByRole("button", { name: "Forward modified" }));
    await waitFor(() => expect(wasCalled("interceptor_forward")).toBe(true));
    expect(lastCall("interceptor_forward")?.args).toMatchObject({
      args: { id: "x1", raw: `${raw.replace("Length: 3", "Length: 5")}cd` },
    });
  });

  it("keeps a paused binary body when its headers are edited", async () => {
    const binary = btoa("POST /a HTTP/1.1\r\nContent-Length: 2\r\n\r\n\xff\x00");
    setInvoke("interceptor_list", () => [PENDING]);
    setInvoke("interceptor_get", () => ({ ...PENDING, raw: "", raw_b64: binary }));
    const user = makeUser();
    renderWithNav(<InterceptView />);
    const ta = await screen.findByDisplayValue(/POST \/a/);
    fireEvent.change(ta, { target: { value: "POST /b HTTP/1.1\nContent-Length: 2" } });
    await user.click(screen.getByRole("button", { name: "Forward modified" }));
    await waitFor(() => expect(wasCalled("interceptor_forward")).toBe(true));
    expect(lastCall("interceptor_forward")?.args).toEqual({
      args: { id: "x1", raw_b64: btoa(atob(binary).replace("/a", "/b")) },
    });
  });

  describe("WebSocket frames", () => {
    const FRAME = { exchange_id: "ws1", seq: 4, direction: "c2s", size: 600, preview: "x".repeat(256) };

    async function openFrame(payload: string) {
      setInvoke("intercept_ws_pending", () => [FRAME]);
      setInvoke("intercept_ws_get", () => btoa(payload));
      const user = makeUser();
      renderWithNav(<InterceptView />);
      await user.click(screen.getByRole("button", { name: "WebSocket" }));
      const editor = await screen.findByRole("textbox", { name: "Frame payload" });
      await waitFor(() => expect(editor).toBeEnabled());
      return { user, editor: editor as HTMLTextAreaElement };
    }

    it("edits the full text payload, not the preview", async () => {
      const { user, editor } = await openFrame("x".repeat(600));
      fireEvent.change(editor, { target: { value: `${editor.value}!` } });
      await user.click(screen.getByRole("button", { name: "Forward modified" }));
      await waitFor(() => expect(wasCalled("intercept_ws_forward")).toBe(true));
      expect(lastCall("intercept_ws_forward")?.args).toEqual({
        args: { exchange_id: "ws1", seq: 4, edited: `${"x".repeat(600)}!` },
      });
    });

    it("edits a binary payload as hex and rejects partial bytes", async () => {
      const { user, editor } = await openFrame("\xff\x00");
      expect(editor.value).toBe("ff 00");
      fireEvent.change(editor, { target: { value: "ff 0" } });
      await user.click(screen.getByRole("button", { name: "Forward modified" }));
      expect(await screen.findByText(/pairs of hex digits/)).toBeInTheDocument();
      expect(wasCalled("intercept_ws_forward")).toBe(false);
      fireEvent.change(editor, { target: { value: "ff 0a" } });
      await user.click(screen.getByRole("button", { name: "Forward modified" }));
      await waitFor(() => expect(wasCalled("intercept_ws_forward")).toBe(true));
      expect(lastCall("intercept_ws_forward")?.args).toEqual({
        args: { exchange_id: "ws1", seq: 4, edited_b64: btoa("\xff\n") },
      });
    });
  });
});
