import { describe, it, expect } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { RepeaterView } from "../RepeaterView";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";

const TAB = { id: "r1", label: "login req", scheme: "https", host: "app.test", port: 443, history_len: 0 };
const RAW = "GET /login HTTP/1.1\r\nHost: app.test\r\n\r\n";

function withRepeater() {
  setInvoke("repeater_list", () => [TAB]);
  setInvoke("repeater_get", () => ({ ...TAB, raw: RAW }));
}

describe("RepeaterView", () => {
  it("shows the no-tabs hint when empty", async () => {
    renderWithNav(<RepeaterView />);
    expect(await screen.findByText(/No tabs\./)).toBeInTheDocument();
  });

  it("loads a staged tab and its request bytes", async () => {
    withRepeater();
    const { container } = renderWithNav(<RepeaterView />);
    expect(await screen.findByText(/login req/)).toBeInTheDocument();
    await waitFor(() => {
      const ta = container.querySelector("textarea") as HTMLTextAreaElement;
      expect(ta.value).toContain("GET /login");
    });
  });

  it("sends the request and renders the response", async () => {
    withRepeater();
    setInvoke("repeater_send", () => ({
      exchange_id: "e1",
      status: 200,
      latency_ms: 7,
      response_size: 20,
      response: "HTTP/1.1 200 OK\r\n\r\npong",
      response_truncated: false,
    }));
    const user = makeUser();
    const { container } = renderWithNav(<RepeaterView />);

    await waitFor(() => {
      const ta = container.querySelector("textarea") as HTMLTextAreaElement;
      expect(ta.value).toContain("GET /login");
    });
    // A string `name` matches the full accessible name, so this hits the
    // "Send" button and not "Send to Arti".
    await user.click(screen.getByRole("button", { name: "Send" }));

    await waitFor(() => expect(wasCalled("repeater_send")).toBe(true));
    // `repeater_send` is struct-wrapped: invoke(cmd, { args: { id, raw, ... } }).
    expect(lastCall("repeater_send")?.args).toMatchObject({ args: { id: "r1" } });
    expect(await screen.findByText(/pong/)).toBeInTheDocument();
    expect(screen.getByText("200")).toBeInTheDocument();
  });

  it("keeps CRLF framing and updates Content-Length after an edit", async () => {
    const raw = "POST /login HTTP/1.1\r\nHost: app.test\r\nContent-Length: 3\r\n\r\na=1";
    setInvoke("repeater_list", () => [TAB]);
    setInvoke("repeater_get", () => ({ ...TAB, raw }));
    const { container } = renderWithNav(<RepeaterView />);
    const ta = container.querySelector("textarea") as HTMLTextAreaElement;
    await waitFor(() => expect(ta.value).toContain("a=1"));
    const user = makeUser();

    fireEvent.change(ta, { target: { value: ta.value.replace("a=1", "a=1234") } });
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(wasCalled("repeater_send")).toBe(true));
    expect(lastCall("repeater_send")?.args).toMatchObject({
      args: { raw: raw.replace("Length: 3", "Length: 6").replace("a=1", "a=1234") },
    });
  });

  it("sends Content-Length as typed when auto Content-Length is off", async () => {
    const raw = "POST / HTTP/1.1\r\nContent-Length: 99\r\n\r\na=1";
    setInvoke("repeater_list", () => [TAB]);
    setInvoke("repeater_get", () => ({ ...TAB, raw }));
    const user = makeUser();
    renderWithNav(<RepeaterView />);
    await screen.findByDisplayValue(/a=1/);

    await user.click(screen.getByRole("checkbox", { name: "auto Content-Length" }));
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(wasCalled("repeater_send")).toBe(true));
    expect(lastCall("repeater_send")?.args).toMatchObject({ args: { raw } });
  });

  it("includes the body in a CSRF PoC after an edit", async () => {
    setInvoke("repeater_list", () => [TAB]);
    setInvoke("repeater_get", () => ({ ...TAB, raw: "POST / HTTP/1.1\r\nHost: app.test\r\n\r\na=1" }));
    setInvoke("csrf_generate", () => ({ html: "<form>" }));
    setInvoke("save_text_file", () => "/home/u/poc.html");
    const user = makeUser();
    renderWithNav(<RepeaterView />);
    const ta = (await screen.findByDisplayValue(/a=1/)) as HTMLTextAreaElement;
    fireEvent.change(ta, { target: { value: `${ta.value}2` } });
    await user.click(screen.getByRole("button", { name: "CSRF PoC" }));
    expect(await screen.findByText("Saved to /home/u/poc.html")).toBeInTheDocument();
    expect(lastCall("save_text_file")?.args).toMatchObject({ contents: "<form>" });
    expect(lastCall("csrf_generate")?.args).toMatchObject({ bodyB64: btoa("a=12") });
  });

  const RESULT = {
    exchange_id: "e1",
    status: 200,
    latency_ms: 7,
    response_size: 20,
    response: "pong",
    response_truncated: false,
  };
  const request = () => screen.getByRole("textbox", { name: "Request" }) as HTMLTextAreaElement;

  it.each(["", "0", "65536", "80a"])("does not send with port %j", async (port) => {
    withRepeater();
    const user = makeUser();
    renderWithNav(<RepeaterView />);
    fireEvent.change(await screen.findByRole("textbox", { name: "Port" }), {
      target: { value: port },
    });
    await user.click(screen.getByRole("button", { name: "Send" }));
    expect(await screen.findByText("Port must be from 1 to 65535.")).toBeInTheDocument();
    expect(wasCalled("repeater_update_target")).toBe(false);
    expect(wasCalled("repeater_send")).toBe(false);
  });

  it("does not send to the old target when the new one is rejected", async () => {
    withRepeater();
    setInvoke("repeater_update_target", () => Promise.reject("no such repeater tab"));
    const user = makeUser();
    renderWithNav(<RepeaterView />);
    await screen.findByDisplayValue(/GET \/login/);
    await user.click(screen.getByRole("button", { name: "Send" }));
    expect(await screen.findByText(/Target not changed: no such/)).toBeInTheDocument();
    expect(wasCalled("repeater_send")).toBe(false);
    expect(screen.getByRole("button", { name: "Send" })).toBeEnabled();
  });

  it("replays a binary request unchanged and keeps its body through a header edit", async () => {
    const binary = btoa("POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\n\xff\x00\n");
    setInvoke("repeater_list", () => [TAB]);
    setInvoke("repeater_get", () => ({ ...TAB, raw: "", raw_b64: binary }));
    setInvoke("repeater_send", () => RESULT);
    const user = makeUser();
    renderWithNav(<RepeaterView />);
    expect(await screen.findByText(/Binary body, 3 bytes/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Send" }));
    await screen.findByText("pong");
    expect(lastCall("repeater_send")?.args).toMatchObject({ args: { raw_b64: binary } });

    fireEvent.change(request(), { target: { value: request().value.replace("POST", "PUT") } });
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() =>
      expect(lastCall("repeater_send")?.args).toMatchObject({
        args: { raw_b64: btoa(atob(binary).replace("POST", "PUT")) },
      }),
    );
  });

  it("keeps edits and responses with their own tab, operable by keyboard", async () => {
    const other = { ...TAB, id: "r2", label: "other req" };
    setInvoke("repeater_list", () => [TAB, other]);
    setInvoke("repeater_get", (args) => ({ ...(args?.id === "r2" ? other : TAB), raw: RAW }));
    let respond = (_: typeof RESULT) => {};
    setInvoke("repeater_send", () => new Promise((resolve) => (respond = resolve)));
    const user = makeUser();
    renderWithNav(<RepeaterView />);
    await screen.findByDisplayValue(/GET \/login/);
    fireEvent.change(request(), { target: { value: "GET /edited HTTP/1.1\n\n" } });
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(wasCalled("repeater_send")).toBe(true));

    screen.getByRole("tab", { name: /login req/ }).focus();
    await user.keyboard("{ArrowRight}");
    expect(screen.getByRole("tab", { name: /other req/ })).toHaveFocus();
    expect(screen.getByRole("tab", { name: /other req/ })).toHaveAttribute("aria-selected", "true");
    await waitFor(() => expect(request().value).toContain("/login"));
    expect(screen.getByRole("button", { name: "Send" })).toBeEnabled();
    respond({ ...RESULT, response_truncated: true });
    await new Promise((r) => setTimeout(r));
    expect(screen.queryByText("pong")).not.toBeInTheDocument();

    await user.keyboard("{ArrowLeft}");
    expect(request().value).toContain("/edited");
    expect(screen.getByText("pong")).toBeInTheDocument();
    expect(screen.getByText(/Only the first 256 KiB is shown/)).toBeInTheDocument();
  });
});
