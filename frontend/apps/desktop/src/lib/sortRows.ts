export type SortDirection = "asc" | "desc";
export type SortValue = string | number | boolean | null;

/** Decimal strings sort as numbers. */
function sortKey(v: SortValue): string | number | null {
  if (v === null) return null;
  if (typeof v === "string" && !/^\s*-?\d+(\.\d+)?\s*$/.test(v)) return v;
  return Number(v);
}

/** Numbers sort before text. */
function compare(a: string | number, b: string | number): number {
  if (typeof a === "number" && typeof b === "number") return a - b;
  if (typeof a === "number") return -1;
  if (typeof b === "number") return 1;
  return a.localeCompare(b);
}

/** Stable sort by `value`. Rows without a value stay last in both directions. */
export function sortRows<T>(
  rows: T[],
  value: (row: T) => SortValue,
  direction: SortDirection,
): T[] {
  const sign = direction === "asc" ? 1 : -1;
  return rows
    .map((row) => ({ row, key: sortKey(value(row)) }))
    .sort((a, b) => {
      if (a.key === null || b.key === null) {
        return Number(a.key === null) - Number(b.key === null);
      }
      return sign * compare(a.key, b.key);
    })
    .map(({ row }) => row);
}
