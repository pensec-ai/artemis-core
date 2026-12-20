import { describe, it, expect } from "vitest";
import { formatDateTime, parseTimestamp, shortTime } from "../time";

describe("time", () => {
  it("parses ISO, epoch seconds and epoch milliseconds to the same instant", () => {
    const ms = Date.parse("2026-11-28T10:00:00.123Z");
    expect(parseTimestamp("2026-11-28T10:00:00.123Z")?.getTime()).toBe(ms);
    expect(parseTimestamp(`${Math.floor(ms / 1000)}.123`)?.getTime()).toBe(ms);
    expect(parseTimestamp(String(ms))?.getTime()).toBe(ms);
  });

  it("formats epochs as a date and time, and passes unknown text through", () => {
    expect(formatDateTime("1795846247.123")).toMatch(/^2026-11-\d\d \d\d:\d\d:\d\d$/);
    expect(formatDateTime("n/a")).toBe("n/a");
  });

  it("shows a relative age for recent epochs", () => {
    expect(shortTime(String(Date.now() / 1000 - 120))).toBe("2m ago");
  });
});
