// Global Vitest setup, run before every test file.
//
//  1. Mark the renderer as "inside Tauri" BEFORE any app module is imported,
//     so `ipc.ts` + `src/api/*` compute `inTauri === true` at module-eval and
//     their guarded code paths (the ones that actually call the backend) run.
//  2. Polyfill the few browser APIs jsdom lacks that the views touch.
//  3. Reset the invoke registry + reinstall defaults before each test.

import "@testing-library/jest-dom/vitest";
import { afterEach, beforeEach, vi } from "vitest";
import { cleanup } from "@testing-library/react";
import { resetInvoke } from "./mocks/tauri-core";
import { resetListeners } from "./mocks/tauri-event";
import { installDefaults } from "./defaults";

// --- 1. Pretend to be inside the Tauri runtime -----------------------------
// `ipc.ts`: `const inTauri = "__TAURI_INTERNALS__" in window`.
(globalThis as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
if (typeof window !== "undefined") {
  (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
}

// --- 2. jsdom polyfills -----------------------------------------------------
// SplitPane (only reached via the full App shell) observes resize.
if (!("ResizeObserver" in globalThis)) {
  class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  (globalThis as unknown as { ResizeObserver: unknown }).ResizeObserver = ResizeObserver;
}

if (typeof window !== "undefined" && !window.matchMedia) {
  window.matchMedia = ((query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
    dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia;
}

// jsdom implements neither of these element scroll APIs; the Agent transcript
// auto-scrolls and the Sequencer paints a canvas heatmap.
if (typeof Element !== "undefined") {
  if (!Element.prototype.scrollTo) Element.prototype.scrollTo = function () {};
  if (!Element.prototype.scrollIntoView) Element.prototype.scrollIntoView = function () {};
}
if (typeof HTMLCanvasElement !== "undefined") {
  // The views that draw guard on a null context; returning null keeps jsdom
  // from logging a noisy "Not implemented" for every canvas.
  HTMLCanvasElement.prototype.getContext = (() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;
}

// Clipboard (CopyRow / Settings "copy PEM" / Collaborator copy buttons).
if (typeof navigator !== "undefined" && !navigator.clipboard) {
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText: vi.fn(async () => {}) },
  });
}

// Blob/anchor download helpers (Settings .pem, Repeater PoC downloads).
if (typeof URL !== "undefined") {
  if (!URL.createObjectURL) URL.createObjectURL = vi.fn(() => "blob:mock") as typeof URL.createObjectURL;
  if (!URL.revokeObjectURL) URL.revokeObjectURL = vi.fn() as typeof URL.revokeObjectURL;
}

// --- 3. Per-test isolation --------------------------------------------------
beforeEach(() => {
  resetInvoke();
  resetListeners();
  installDefaults();
});

afterEach(() => {
  cleanup();
});
