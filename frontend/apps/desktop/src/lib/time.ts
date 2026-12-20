/** Parse a backend timestamp: ISO-8601, or epoch seconds / milliseconds
 *  ("1795846247.123"). Returns `null` when it is none of these. */
export function parseTimestamp(ts: string): Date | null {
  let d: Date;
  if (/^\d+(\.\d+)?$/.test(ts)) {
    const n = Number(ts);
    d = new Date(n >= 1e11 ? n : n * 1000);
  } else {
    d = new Date(ts);
  }
  return Number.isNaN(d.getTime()) ? null : d;
}

function pad(n: number): string {
  return String(n).padStart(2, "0");
}

/** Local wall-clock time, `HH:MM:SS`. */
export function formatTime(ts: string): string {
  const d = parseTimestamp(ts);
  if (!d) return ts;
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** Local date and time, `YYYY-MM-DD HH:MM:SS`. */
export function formatDateTime(ts: string): string {
  const d = parseTimestamp(ts);
  if (!d) return ts;
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${formatTime(ts)}`;
}

/** Compact age for table cells: `12s ago`, `5m ago`, `3h ago`, then the date. */
export function shortTime(ts: string): string {
  const d = parseTimestamp(ts);
  if (!d) return ts;
  const ago = Date.now() - d.getTime();
  if (ago < 60_000) return `${Math.max(0, Math.floor(ago / 1000))}s ago`;
  if (ago < 3_600_000) return `${Math.floor(ago / 60_000)}m ago`;
  if (ago < 86_400_000) return `${Math.floor(ago / 3_600_000)}h ago`;
  return formatDateTime(ts).slice(0, 10);
}
