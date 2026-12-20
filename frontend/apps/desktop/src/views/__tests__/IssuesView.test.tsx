import { afterEach, describe, it, expect, vi } from "vitest";
import { act, screen, waitFor, render } from "@testing-library/react";
import { IssuesView } from "../IssuesView";
import { FindingDetail } from "../FindingDetail";
import type { Evidence } from "../../api/findings";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";

const ROW = {
  id: "f1",
  rule_id: "sqli",
  name: "SQL Injection",
  severity: "high" as const,
  confidence: "firm",
  host: "app.test",
  port: 443,
  path: "/login",
  insertion_point: "username",
  status: "open" as const,
  last_seen: new Date().toISOString(),
  source: "active",
};

const FULL = {
  ...ROW,
  scheme: "https",
  detail: "Classic error-based SQLi.",
  evidence: [],
  first_seen: new Date().toISOString(),
};

describe("IssuesView", () => {
  it("shows the empty state", async () => {
    renderWithNav(<IssuesView />);
    expect(await screen.findByText(/No findings yet/)).toBeInTheDocument();
  });

  it("lists findings and opens a detail panel on select", async () => {
    setInvoke("findings_list", () => [ROW]);
    setInvoke("findings_get", () => FULL);
    const user = makeUser();
    renderWithNav(<IssuesView />);

    await user.click(await screen.findByText("SQL Injection"));
    await waitFor(() => expect(wasCalled("findings_get")).toBe(true));
    expect(await screen.findByText("Classic error-based SQLi.")).toBeInTheDocument();
  });

  it("confirms a finding, persisting via findings_set_status", async () => {
    setInvoke("findings_list", () => [ROW]);
    setInvoke("findings_get", () => FULL);
    setInvoke("findings_set_status", () => true);
    const user = makeUser();
    renderWithNav(<IssuesView />);

    await user.click(await screen.findByText("SQL Injection"));
    await user.click(await screen.findByRole("button", { name: "Confirm" }));

    await waitFor(() => expect(wasCalled("findings_set_status")).toBe(true));
    expect(lastCall("findings_set_status")?.args).toMatchObject({ id: "f1", status: "confirmed" });
  });

  it("toggles passive scanning", async () => {
    setInvoke("scanner_passive_enable", (a) => !(a as { enabled: boolean }).enabled);
    const user = makeUser();
    renderWithNav(<IssuesView />);
    await user.click(screen.getByRole("checkbox"));
    await waitFor(() => expect(wasCalled("scanner_passive_enable")).toBe(true));
  });

  it("opens a finding from the keyboard", async () => {
    setInvoke("findings_list", () => [ROW]);
    setInvoke("findings_get", () => FULL);
    const user = makeUser();
    renderWithNav(<IssuesView />);
    (await screen.findByRole("button", { name: /SQL Injection/ })).focus();
    await user.keyboard("{Enter}");
    expect(await screen.findByText("Classic error-based SQLi.")).toBeInTheDocument();
  });

  it("reports a failed status change", async () => {
    setInvoke("findings_list", () => [ROW]);
    setInvoke("findings_get", () => FULL);
    setInvoke("findings_set_status", () => {
      throw "database is locked";
    });
    const user = makeUser();
    renderWithNav(<IssuesView />);
    await user.click(await screen.findByText("SQL Injection"));
    await user.click(await screen.findByRole("button", { name: "Confirm" }));
    expect(
      await screen.findByText("Could not change the status: database is locked"),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Confirm" })).toBeEnabled();
  });

  it("says when a finding no longer exists", async () => {
    setInvoke("findings_list", () => [ROW]);
    setInvoke("findings_get", () => null);
    const user = makeUser();
    renderWithNav(<IssuesView />);
    await user.click(await screen.findByText("SQL Injection"));
    expect(await screen.findByText("This finding no longer exists.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.queryByText("This finding no longer exists.")).not.toBeInTheDocument();
  });
});

describe("IssuesView refresh", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("picks up new findings while the tab is open", async () => {
    vi.useFakeTimers();
    let rows: (typeof ROW)[] = [];
    setInvoke("findings_list", () => rows);
    renderWithNav(<IssuesView />, { seed: (nav) => nav.setTab("issues") });
    await act(() => vi.advanceTimersByTimeAsync(100));
    expect(screen.queryByText("SQL Injection")).not.toBeInTheDocument();

    rows = [ROW];
    await act(() => vi.advanceTimersByTimeAsync(5_000));
    expect(screen.getByText("SQL Injection")).toBeInTheDocument();
  });
});

describe("FindingDetail", () => {
  const EVIDENCE = {
    exchange_id: null,
    request_b64: null,
    response_b64: null,
    highlights: [],
    note: "matched",
  };
  const show = (evidence: Evidence[], extra = {}) =>
    render(
      <FindingDetail
        finding={{ ...FULL, ...extra, evidence }}
        busy={false}
        onSetStatus={() => {}}
        onClose={() => {}}
      />,
    );

  it("formats epoch timestamps", () => {
    show([], { first_seen: "1795846247.123", last_seen: "1795846247123" });
    expect(screen.getAllByText(/^2026-11-\d\d \d\d:\d\d:\d\d$/)).toHaveLength(2);
  });

  it("loads request and response from the linked exchange, and collapses them", async () => {
    setInvoke("get_exchange", () => ({ request: "GET /a HTTP/1.1", response: "HTTP/1.1 200 OK" }));
    const user = makeUser();
    show([{ ...EVIDENCE, exchange_id: "0190-exchange" }]);
    expect(await screen.findByText("GET /a HTTP/1.1")).toBeInTheDocument();
    expect(screen.getByText("HTTP/1.1 200 OK")).toBeInTheDocument();
    expect(lastCall("get_exchange")?.args).toEqual({ id: "0190-exchange" });
    expect(screen.getByRole("button", { name: "Copy request" })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Request" }));
    expect(screen.queryByText("GET /a HTTP/1.1")).not.toBeInTheDocument();
  });

  it("shows inline evidence without loading the exchange", () => {
    show([{ ...EVIDENCE, exchange_id: "e1", request_b64: btoa("GET /payload HTTP/1.1") }]);
    expect(screen.getByText("GET /payload HTTP/1.1")).toBeInTheDocument();
    expect(wasCalled("get_exchange")).toBe(false);
  });

  it("renders metadata, detail and status actions", () => {
    const onSetStatus = () => {};
    render(
      <FindingDetail finding={FULL} busy={false} onSetStatus={onSetStatus} onClose={() => {}} />,
    );
    expect(screen.getByText("SQL Injection")).toBeInTheDocument();
    expect(screen.getByText("Classic error-based SQLi.")).toBeInTheDocument();
    expect(screen.getByText("No captured evidence.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Confirm" })).toBeInTheDocument();
  });

  it("invokes onSetStatus when a triage button is clicked", async () => {
    let got: string | null = null;
    const user = makeUser();
    render(
      <FindingDetail
        finding={FULL}
        busy={false}
        onSetStatus={(s) => (got = s)}
        onClose={() => {}}
      />,
    );
    await user.click(screen.getByRole("button", { name: "Fixed" }));
    expect(got).toBe("fixed");
  });
});
