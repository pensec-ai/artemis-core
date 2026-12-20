import { afterEach, describe, it, expect, vi } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import { SchedulerView } from "../SchedulerView";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";

const SCHED = {
  id: "s1",
  name: "nightly",
  enabled: true,
  cron: "0 2 * * *",
  kind: "active_scan",
  target: "https://app.test",
  nextRun: null,
  lastRun: null,
};

describe("SchedulerView", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("shows the empty state", async () => {
    renderWithNav(<SchedulerView />);
    expect(await screen.findByText(/No schedules yet/)).toBeInTheDocument();
  });

  it("lists schedules and toggles enabled", async () => {
    setInvoke("schedules_list", () => [SCHED]);
    setInvoke("schedule_set_enabled", () => true);
    const user = makeUser();
    renderWithNav(<SchedulerView />);

    expect(await screen.findByText("nightly")).toBeInTheDocument();
    await user.click(screen.getByRole("checkbox"));
    await waitFor(() => expect(wasCalled("schedule_set_enabled")).toBe(true));
    expect(lastCall("schedule_set_enabled")?.args).toMatchObject({ id: "s1", enabled: false });
  });

  it("creates a schedule via scanner_schedule", async () => {
    setInvoke("scanner_schedule", () => ({ id: "new" }));
    const user = makeUser();
    renderWithNav(<SchedulerView />);

    await user.type(screen.getByPlaceholderText(/nightly scan/), "weekly scan");
    await user.type(screen.getByPlaceholderText("https://app.example.com"), "https://target.test");
    await user.click(screen.getByRole("button", { name: /Create schedule/ }));

    await waitFor(() => expect(wasCalled("scanner_schedule")).toBe(true));
    expect(lastCall("scanner_schedule")?.args).toMatchObject({
      name: "weekly scan",
      target: "https://target.test",
      kind: "active_scan",
    });
  });

  it("validates required fields before creating", async () => {
    const user = makeUser();
    renderWithNav(<SchedulerView />);
    await user.click(screen.getByRole("button", { name: /Create schedule/ }));
    expect(await screen.findByText(/Enter a name, a cron expression and a URL/)).toBeInTheDocument();
  });

  it("updates run times while the tab is open", async () => {
    vi.useFakeTimers();
    let lastRun: string | null = null;
    setInvoke("schedules_list", () => [{ ...SCHED, lastRun }]);
    renderWithNav(<SchedulerView />, { seed: (nav) => nav.setTab("scheduler") });
    await act(() => vi.advanceTimersByTimeAsync(100));
    expect(screen.queryByText(/ago$/)).not.toBeInTheDocument();
    lastRun = new Date().toISOString();
    await act(() => vi.advanceTimersByTimeAsync(15_000));
    expect(screen.getByText(/ago$/)).toBeInTheDocument();
  });

  it("shows a run that is due as now", async () => {
    const nextRun = new Date(Date.now() - 5_000).toISOString();
    setInvoke("schedules_list", () => [{ ...SCHED, nextRun }]);
    renderWithNav(<SchedulerView />);
    expect(await screen.findByText("now")).toBeInTheDocument();
    expect(screen.queryByText(/ago$/)).not.toBeInTheDocument();
  });

  it("deletes a schedule after confirmation", async () => {
    setInvoke("schedules_list", () => [SCHED]);
    setInvoke("schedule_delete", () => true);
    const user = makeUser();
    renderWithNav(<SchedulerView />);
    await user.click(await screen.findByRole("button", { name: "Delete schedule nightly" }));
    expect(wasCalled("schedule_delete")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(lastCall("schedule_delete")?.args).toEqual({ id: "s1" }));
  });
});
