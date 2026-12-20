import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, fireEvent, screen } from "@testing-library/react";
import { formatPayload, WebSocketFrames } from "../WebSocketFrames";
import { useNav, type Tab } from "../../context";
import { renderWithNav } from "../../test/render";
import { mockViewport } from "../../test/viewport";
import { callsFor, setInvoke } from "../../test/mocks/tauri-core";

const total = 2300;

beforeEach(() => {
  mockViewport();
  setInvoke("proxy_websocket_frames", (a) => {
    const { since_seq = 0, limit } = a?.args as { since_seq?: number; limit: number };
    return Array.from({ length: Math.min(limit, total - since_seq) }, (_, i) => ({
      seq: since_seq + i + 1,
      ts: 0,
      direction: "s2c",
      opcode: 1,
      fin: true,
      size: 300,
      preview: `preview ${since_seq + i + 1}`,
    }));
  });
});
afterEach(() => {
  vi.restoreAllMocks();
});

it("reads every frame and shows a complete payload", async () => {
  setInvoke("websocket_frame_payload", (a) => btoa(`full payload ${a?.seq}`));
  renderWithNav(<WebSocketFrames exchangeId="e1" />);
  expect(await screen.findByText("Frames (2300)")).toBeInTheDocument();
  fireEvent.click(screen.getByText("preview 2"));
  expect(await screen.findByText("full payload 2")).toBeInTheDocument();
});

it("stops polling while another tab is open", async () => {
  let setTab: (t: Tab) => void = () => {};
  const Probe = () => {
    setTab = useNav().setTab;
    return null;
  };
  renderWithNav(<WebSocketFrames exchangeId="e1" />, { extra: <Probe /> });
  await screen.findByText("Frames (2300)");
  act(() => setTab("issues"));
  const before = callsFor("proxy_websocket_frames").length;
  await new Promise((r) => setTimeout(r, 600));
  expect(callsFor("proxy_websocket_frames")).toHaveLength(before);
});

it("formats binary payloads as hex", () => {
  expect(formatPayload(new Uint8Array([0x41, 0, 0xff]), 2)).toMatch(/^00000000  41 00 ff +A\.\.$/);
  expect(formatPayload(new TextEncoder().encode("h\u00e9"), 1)).toBe("h\u00e9");
});
