// Status range fields shared by the two proxy rule editors. Drafts keep the
// typed text so a half-typed value is never turned into a number.

export type StatusRange = { status_min: string; status_max: string };

export function statusText(v: number | null): string {
  return v === null ? "" : String(v);
}

export function statusValue(text: string): number | null {
  return text.trim() === "" ? null : Number(text);
}

export function statusRangeError({ status_min, status_max }: StatusRange): string | null {
  const filled = [status_min, status_max].filter((s) => s.trim() !== "");
  if (filled.some((s) => !/^[1-5]\d\d$/.test(s.trim()))) return "Status must be from 100 to 599.";
  if (filled.length === 2 && Number(status_min) > Number(status_max)) {
    return "The lowest status is above the highest.";
  }
  return null;
}
