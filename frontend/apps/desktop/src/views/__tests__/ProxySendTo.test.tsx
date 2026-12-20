import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { ProxyView } from "../ProxyView";
import { RepeaterView } from "../RepeaterView";
import { renderWithNav, makeUser } from "../../test/render";
import { mockViewport } from "../../test/viewport";
import { lastCall, setInvoke, wasCalled } from "../../test/mocks/tauri-core";

const ROW = {
  id: "ex1",
  ts: new Date().toISOString(),
  method: "POST",
  scheme: "https",
  host: "app.test",
  port: 443,
  path: "/upload",
  status_code: 200,
  request_size: 100,
  response_size: 200,
  latency_ms: 12,
  tool_source: "proxy",
  protocol: "http/1.1",
  ws_frame_count: 0,
};

describe("sending a captured request to Repeater", () => {
  beforeEach(() => {
    mockViewport();
    setInvoke("list_history", () => [ROW]);
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function sendToRepeater() {
    const user = makeUser();
    renderWithNav(<ProxyView />, { extra: <RepeaterView /> });
    fireEvent.contextMenu(await screen.findByText("/upload"));
    await user.click(screen.getByText("Send to Repeater"));
  }

  it("uses the stored bytes and says when some are missing", async () => {
    const b64 = btoa("POST /upload HTTP/1.1\r\n\r\n\xff\x00");
    const tab = { id: "r1", label: "t", scheme: "https", host: "app.test", port: 443 };
    setInvoke("exchange_raw_request", () => ({ b64, truncated: true }));
    setInvoke("repeater_create", () => "r1");
    setInvoke("repeater_list", () => (wasCalled("repeater_create") ? [tab] : []));
    setInvoke("repeater_get", () => ({ ...tab, raw: "", raw_b64: b64 }));
    await sendToRepeater();
    await waitFor(() => expect(wasCalled("repeater_create")).toBe(true));
    expect(lastCall("repeater_create")?.args).toMatchObject({ args: { raw_b64: b64 } });
    expect(await screen.findByText(/captured incomplete/)).toBeInTheDocument();
  });

  it("reports a failed read instead of sending a made-up request", async () => {
    setInvoke("exchange_raw_request", () => Promise.reject("disk error"));
    await sendToRepeater();
    expect(await screen.findByText(/Could not send to Repeater: disk error/)).toBeInTheDocument();
    expect(wasCalled("repeater_create")).toBe(false);
  });
});
