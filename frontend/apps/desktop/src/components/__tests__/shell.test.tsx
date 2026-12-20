import { beforeEach, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import App from "../../App";
import { ErrorBoundary } from "../ErrorBoundary";
import { SplitPane } from "../SplitPane";
import { setInvoke } from "../../test/mocks/tauri-core";
import { emit } from "../../test/mocks/tauri-event";

beforeEach(() => window.localStorage?.clear());

it("contains a failing view and reloads it", () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  let broken = true;
  const Broken = () => {
    if (broken) throw new Error("bad row");
    return <p>recovered</p>;
  };
  render(
    <>
      <ErrorBoundary name="Issues">
        <Broken />
      </ErrorBoundary>
      <p>other view</p>
    </>,
  );
  expect(screen.getByText("Issues could not be displayed")).toBeInTheDocument();
  expect(screen.getByText("other view")).toBeInTheDocument();
  broken = false;
  fireEvent.click(screen.getByRole("button", { name: "Reload view" }));
  expect(screen.getByText("recovered")).toBeInTheDocument();
});

it("resizes a split with the keyboard", () => {
  render(
    <SplitPane direction="horizontal" minFraction={0.2} maxFraction={0.8}>
      <p>a</p>
      <p>b</p>
    </SplitPane>,
  );
  const divider = screen.getByRole("separator");
  const press = (key: string) => {
    fireEvent.keyDown(divider, { key });
    return divider.getAttribute("aria-valuenow");
  };
  expect(press("ArrowRight")).toBe("52");
  expect(press("ArrowUp")).toBe("52");
  expect(press("Home")).toBe("20");
  expect(press("ArrowLeft")).toBe("20");
  expect(press("Enter")).toBe("50");
});

it("follows the proxy and held responses in the header", async () => {
  render(<App />);
  const header = screen.getByRole("banner");
  await waitFor(() => expect(header).toHaveTextContent("proxy: stopped"));
  await act(async () => emit("proxy-event", { type: "proxy_started", listen: "127.0.0.1:9999" }));
  expect(header).toHaveTextContent("proxy: 127.0.0.1:9999");
  await act(async () => emit("proxy-event", { type: "proxy_stopped" }));
  await waitFor(() => expect(header).toHaveTextContent("proxy: stopped"));

  setInvoke("interceptor_status", () => ({ enabled: true, pending: 4 }));
  await act(async () =>
    emit("proxy-event", { type: "response_intercepted", id: "r1", status: 200, size: 1 }),
  );
  expect(screen.getByRole("button", { name: /^Intercept ?4$/ })).toBeInTheDocument();
});

it("shows why intercept could not be toggled", async () => {
  setInvoke("interceptor_enable", () => {
    throw "not available";
  });
  render(<App />);
  fireEvent.click(within(screen.getByRole("banner")).getByTitle("Toggle request interception"));
  expect(await screen.findByText("Intercept is still off: not available")).toBeInTheDocument();
});
