import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { ProxyView } from "../ProxyView";
import { useNav } from "../../context";
import { renderWithNav, makeUser } from "../../test/render";
import { mockViewport } from "../../test/viewport";
import { callsFor, setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";
import { emit } from "../../test/mocks/tauri-event";

const ROW = {
  id: "ex1",
  ts: new Date().toISOString(),
  method: "GET",
  scheme: "https",
  host: "app.test",
  port: 443,
  path: "/login",
  status_code: 200,
  request_size: 100,
  response_size: 200,
  latency_ms: 12,
  tool_source: "proxy",
  protocol: "http/1.1",
  ws_frame_count: 0,
};

describe("ProxyView", () => {
  afterEach(() => window.localStorage?.clear());

  it("renders the stopped proxy controls", async () => {
    renderWithNav(<ProxyView />);
    expect(await screen.findByText("stopped")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Start" })).toBeInTheDocument();
    expect(screen.getByText("Select an exchange.")).toBeInTheDocument();
  });

  it("starts the proxy via proxy_start", async () => {
    setInvoke("proxy_start", () => "127.0.0.1:8080");
    setInvoke("launch_browser", () => "ok");
    const user = makeUser();
    renderWithNav(<ProxyView />);

    await user.click(await screen.findByRole("button", { name: "Start" }));

    await waitFor(() => expect(wasCalled("proxy_start")).toBe(true));
    // Struct-wrapped: invoke("proxy_start", { args: { listen } }).
    expect(lastCall("proxy_start")?.args).toMatchObject({ args: { listen: "127.0.0.1:8080" } });
  });

  it("queries history on mount and re-queries with a search filter", async () => {
    // The history list is rendered through @tanstack/react-virtual, which
    // measures zero height under jsdom and so paints no rows. We assert the
    // backend query instead — the integration point that actually matters.
    setInvoke("list_history", () => [ROW]);
    const user = makeUser();
    renderWithNav(<ProxyView />);

    await waitFor(() => expect(wasCalled("list_history")).toBe(true));

    await user.type(screen.getByPlaceholderText(/search:/), "login");
    await waitFor(() => {
      const filter = lastCall("list_history")?.args?.filter as { search?: string } | undefined;
      expect(filter?.search).toContain("login");
    });
  });

  describe("history grid", () => {
    // Newest first, as list_history returns them.
    const ROWS = ["e4", "e3", "e2", "e1"].map((id) => ({ ...ROW, id, path: `/${id}` }));
    const row = (id: string) => screen.getByText(`/${id}`).closest("[data-selected]") as HTMLElement;
    const selectedIds = () =>
      ROWS.map((r) => r.id).filter((id) => row(id).dataset.selected === "true");

    beforeEach(() => {
      mockViewport();
      setInvoke("list_history", () => ROWS);
      setInvoke("get_exchange", () => ({ request: "", response: "" }));
    });
    afterEach(() => {
      vi.restoreAllMocks();
    });

    it("sends a request to the Organizer", async () => {
      setInvoke("organizer_add", () => ({ id: "o1" }));
      renderWithNav(<ProxyView />);
      fireEvent.contextMenu(await screen.findByText("/e2"));
      fireEvent.click(screen.getByRole("menuitem", { name: "Send to Organizer" }));

      expect(await screen.findByText("Added to Organizer")).toBeInTheDocument();
      expect(lastCall("organizer_add")?.args).toMatchObject({
        kind: "exchange",
        refId: "e2",
        title: "GET https://app.test/e2",
      });
    });

    it("toggles with cmd/ctrl, ranges with shift and resets on a plain click", async () => {
      renderWithNav(<ProxyView />);
      fireEvent.click(await screen.findByText("/e4"));
      fireEvent.click(row("e2"), { metaKey: true });
      expect(selectedIds()).toEqual(["e4", "e2"]);
      fireEvent.click(row("e4"), { ctrlKey: true });
      expect(selectedIds()).toEqual(["e2"]);

      fireEvent.click(row("e3"));
      fireEvent.click(row("e1"), { shiftKey: true });
      expect(selectedIds()).toEqual(["e3", "e2", "e1"]);
      fireEvent.click(row("e4"));
      expect(selectedIds()).toEqual(["e4"]);
    });

    it("records a multi-selection as a macro, oldest request first", async () => {
      setInvoke("macros_record", () => ({ id: "m1", steps: 3 }));
      const user = makeUser();
      renderWithNav(<ProxyView />);
      fireEvent.click(await screen.findByText("/e3"));
      fireEvent.click(row("e1"), { shiftKey: true });
      fireEvent.contextMenu(row("e2"));
      expect(selectedIds()).toEqual(["e3", "e2", "e1"]);

      fireEvent.click(screen.getByRole("menuitem", { name: "Save 3 requests as macro…" }));
      await user.type(screen.getByLabelText("Name"), "login{Enter}");

      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expect(lastCall("macros_record")?.args).toEqual({
        name: "login",
        exchangeIds: ["e1", "e2", "e3"],
      });
    });

    it("right-clicking outside the selection selects just that row", async () => {
      renderWithNav(<ProxyView />);
      fireEvent.click(await screen.findByText("/e4"));
      fireEvent.click(row("e3"), { metaKey: true });
      fireEvent.contextMenu(row("e1"));
      expect(selectedIds()).toEqual(["e1"]);
      expect(screen.getByRole("menuitem", { name: "Save request as macro…" })).toBeInTheDocument();
    });

    const choose = async (path: string, item: string) => {
      fireEvent.contextMenu(await screen.findByText(path));
      fireEvent.click(screen.getByRole("menuitem", { name: item }));
    };

    it("sends the clicked row's own response to the Comparer", async () => {
      setInvoke("get_exchange", (a) => ({ request: "", response: `response of ${a?.id}` }));
      let inputs: [string?, string?] = [];
      const Probe = () => {
        inputs = useNav().comparerInputs;
        return null;
      };
      renderWithNav(<ProxyView />, { extra: <Probe /> });
      fireEvent.click(await screen.findByText("/e4"));
      await screen.findByText("response of e4");
      await choose("/e1", "Send response to Comparer");
      await waitFor(() => expect(inputs[0]).toBe("response of e1"));
    });

    it("keeps the latest selection when an earlier read finishes last", async () => {
      const reads = new Map<string, (v: unknown) => void>();
      setInvoke("get_exchange", (a) => new Promise((r) => reads.set(a?.id as string, r)));
      renderWithNav(<ProxyView />);
      fireEvent.click(await screen.findByText("/e4"));
      fireEvent.click(row("e3"));
      await act(async () => reads.get("e3")!({ request: "body e3", response: "" }));
      await act(async () => reads.get("e4")!({ request: "body e4", response: "" }));
      expect(screen.getByText("body e3")).toBeInTheDocument();
      expect(screen.queryByText("body e4")).not.toBeInTheDocument();
    });

    it("replaces old bodies with the error when a read fails", async () => {
      setInvoke("get_exchange", (a) => {
        if (a?.id === "e3") throw "database is locked";
        return { request: "body e4", response: "" };
      });
      renderWithNav(<ProxyView />);
      fireEvent.click(await screen.findByText("/e4"));
      await screen.findByText("body e4");
      fireEvent.click(row("e3"));
      expect(await screen.findByText("database is locked")).toBeInTheDocument();
      expect(screen.queryByText("body e4")).not.toBeInTheDocument();
    });

    const start = (id: string, path: string) =>
      act(async () =>
        emit("proxy-event", {
          type: "exchange_start", id, method: "GET", host: "app.test", port: 443, path, tls: true,
        }),
      );
    const complete = (id: string) =>
      act(async () =>
        emit("proxy-event", {
          type: "exchange_complete", id, status: 200, latency_ms: 1, request_bytes: 1, response_bytes: 1,
        }),
      );

    it("loads an in-flight exchange once it is stored", async () => {
      setInvoke("get_exchange", () => ({ request: "body e5", response: "" }));
      renderWithNav(<ProxyView />);
      await screen.findByText("/e4");
      await start("e5", "/slow");
      fireEvent.click(await screen.findByText("/slow"));
      expect(screen.getByText("Waiting for the response…")).toBeInTheDocument();
      expect(wasCalled("get_exchange")).toBe(false);

      setInvoke("list_history", () => [{ ...ROW, id: "e5", path: "/slow" }, ...ROWS]);
      await complete("e5");
      expect(await screen.findByText("body e5")).toBeInTheDocument();
      expect(screen.getAllByText("/slow")).toHaveLength(1);
    });

    it("hides in-flight rows that do not match the search and drops the rest on completion", async () => {
      const user = makeUser();
      renderWithNav(<ProxyView />);
      await user.type(screen.getByLabelText("Search history"), "login");
      setInvoke("list_history", () => []);
      await waitFor(() =>
        expect(lastCall("list_history")?.args?.filter).toMatchObject({ search: "login" }),
      );
      await start("f1", "/logo.png");
      await start("f2", "/login");
      expect(await screen.findByText("/login")).toBeInTheDocument();
      expect(screen.queryByText("/logo.png")).not.toBeInTheDocument();
      // Stored, but its content turned out not to match the search.
      await complete("f2");
      await waitFor(() => expect(screen.queryByText("/login")).not.toBeInTheDocument(), {
        timeout: 3000,
      });
    });

    it("repeats a read that was asked for while one was running", async () => {
      let finish: (v: unknown) => void = () => {};
      setInvoke("list_history", (a) =>
        (a?.filter as { search?: string }).search
          ? [{ ...ROW, id: "n1", path: "/new-result" }]
          : new Promise((r) => (finish = r)),
      );
      renderWithNav(<ProxyView />);
      fireEvent.change(screen.getByLabelText("Search history"), { target: { value: "new" } });
      await new Promise((r) => setTimeout(r, 350));
      await act(async () => finish(ROWS));
      expect(await screen.findByText("/new-result")).toBeInTheDocument();
      expect(screen.queryByText("/e4")).not.toBeInTheDocument();
    });

    it("pages in older rows and keeps them through live refreshes", async () => {
      const all = Array.from({ length: 1800 }, (_, i) => {
        const id = `x${String(1800 - i).padStart(5, "0")}`;
        return { ...ROW, id, path: `/${id}` };
      });
      setInvoke("history_count", () => all.length);
      setInvoke("list_history", (a) => {
        const f = a?.filter as { limit: number; before_id?: string; ids?: string[] };
        return all
          .filter((r) => (!f.before_id || r.id < f.before_id) && (!f.ids || f.ids.includes(r.id)))
          .slice(0, f.limit);
      });
      renderWithNav(<ProxyView />);
      expect(await screen.findByText("500 of 1,800")).toBeInTheDocument();

      const list = screen.getByRole("listbox", { name: "Requests" });
      const toEnd = () => fireEvent.keyDown(list, { key: "End" });
      const scrolled = (top: number) => {
        list.scrollTop = top;
        fireEvent.scroll(list);
      };
      toEnd();
      scrolled(500 * 28 - 600);
      expect(await screen.findByText("1,500 of 1,800")).toBeInTheDocument();
      scrolled(1500 * 28 - 600);
      await waitFor(() => expect(screen.queryByText(/ of 1,800/)).not.toBeInTheDocument());

      // A request that started long ago is stored between rows already loaded.
      all.splice(900, 0, { ...ROW, id: `${all[899].id}-late`, path: "/late" });
      all.sort((a, b) => (a.id < b.id ? 1 : -1));
      await complete(all.find((r) => r.path === "/late")!.id);
      scrolled(all.findIndex((r) => r.path === "/late") * 28);
      expect(await screen.findByText("/late")).toBeInTheDocument();
      expect(screen.queryByText(/ of 1,801/)).not.toBeInTheDocument();
    });

    it("filters by status on the backend, so it covers all of the history", async () => {
      renderWithNav(<ProxyView />);
      await screen.findByText("/e4");
      fireEvent.click(screen.getByRole("button", { name: /status:/ }));
      fireEvent.click(screen.getByLabelText("2xx success"));
      await waitFor(() =>
        expect(lastCall("list_history")?.args?.filter).toMatchObject({
          status_classes: [1, 3, 4, 5, 0],
        }),
      );
    });

    it("reports an active scan in place", async () => {
      let finish: (v: unknown) => void = () => {};
      setInvoke("scanner_active_scan", () => new Promise((r) => (finish = r)));
      let tab = "";
      const Probe = () => {
        tab = useNav().tab;
        return null;
      };
      renderWithNav(<ProxyView />, { extra: <Probe /> });
      await choose("/e2", "Active scan");
      expect(screen.getByText("Scanning")).toBeInTheDocument();
      await act(async () =>
        finish({
          jobs: 3,
          findingIds: ["f1", "f2"],
          pluginChecks: [{ plugin: "p", check: "c", ok: false, error: "boom" }],
        }),
      );
      expect(screen.getByText("Scan finished, 2 findings. p c failed: boom")).toBeInTheDocument();
      expect(tab).toBe("proxy");
      fireEvent.click(screen.getByRole("button", { name: "View finding" }));
      expect(tab).toBe("issues");
    });

    it("does not present a scan with failed requests as clean", async () => {
      setInvoke("scanner_active_scan", () => ({
        jobs: 3, findingIds: [], failedRequests: 12, lastError: "connection refused",
      }));
      renderWithNav(<ProxyView />);
      await choose("/e2", "Active scan");
      expect(
        await screen.findByText(
          "Scan incomplete, 0 findings. 12 requests failed, last error: connection refused",
        ),
      ).toBeInTheDocument();
    });

    it("copies the stored request as a curl command", async () => {
      const writeText = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue();
      setInvoke("exchange_raw_request", () => ({
        b64: btoa("POST /$(id) HTTP/1.1\r\nHost: app.test\r\nCookie: a=1\r\n\r\nx=1"),
        truncated: false,
      }));
      renderWithNav(<ProxyView />);
      await choose("/e2", "Copy as curl");
      await screen.findByText("Copied");
      const command = writeText.mock.calls[0][0];
      for (const part of ["'https://app.test/$(id)'", "-H 'Cookie: a=1'", "--data-raw 'x=1'"]) {
        expect(command).toContain(part);
      }
    });

    it("is operable from the keyboard, menu and submenu included", async () => {
      const user = makeUser();
      renderWithNav(<ProxyView />);
      await screen.findByText("/e4");
      const list = screen.getByRole("listbox", { name: "Requests" });
      list.focus();
      await user.keyboard("{ArrowDown}{ArrowDown}");
      expect(selectedIds()).toEqual(["e3"]);
      await user.keyboard("{Shift>}{ArrowDown}{/Shift}");
      expect(selectedIds()).toEqual(["e3", "e2"]);

      await user.keyboard("{Shift>}{F10}{/Shift}");
      expect(screen.getByRole("menuitem", { name: "Send to Repeater" })).toHaveFocus();
      await user.keyboard("{ArrowUp}{ArrowUp}{ArrowUp}{ArrowUp}");
      expect(screen.getByRole("menuitem", { name: /Highlight/ })).toHaveFocus();
      await user.keyboard("{ArrowRight}");
      const submenu = within(screen.getByRole("menu", { name: "Highlight" }));
      expect(submenu.getByRole("menuitem", { name: "Red" })).toHaveFocus();
      await user.keyboard("{Escape}");
      expect(screen.getByRole("menuitem", { name: /Highlight/ })).toHaveFocus();
      await user.keyboard("{Enter}{Enter}");
      expect(row("e2").className).toContain("bg-err/25");
      expect(screen.queryByRole("menu")).not.toBeInTheDocument();
      expect(list).toHaveFocus();

      await user.keyboard("{ContextMenu}{Escape}");
      expect(screen.queryByRole("menu")).not.toBeInTheDocument();
      expect(list).toHaveFocus();
      await user.keyboard("{Enter}");
      expect(screen.getByLabelText("Request")).toHaveFocus();
    });

    it("limits the grid to the endpoint opened from the Site Map", async () => {
      const endpoint = { scheme: "http", host: "localhost", port: 3000, path: "/" };
      const user = makeUser();
      renderWithNav(<ProxyView />, { seed: (nav) => nav.openInProxy(endpoint) });
      await waitFor(() => expect(lastCall("list_history")?.args?.filter).toMatchObject({ endpoint }));
      await user.click(screen.getByRole("button", { name: "Show all requests" }));
      await waitFor(() =>
        expect(callsFor("list_history").at(-1)?.args?.filter).toMatchObject({ endpoint: undefined }),
      );
    });
  });
});
